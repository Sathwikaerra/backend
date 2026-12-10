import crypto from 'node:crypto'
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib'
import { config } from './config.js'
import { binary, query, t, transaction } from './db.js'
import { sendAuditTrailEmail, sendSigningCompleted, sendSigningInvite } from './mailer.js'
import { emitContractEvent } from './webhooks.js'

/*
 * Contract signing: private links, invitations in signing order, and the final signed PDF.
 * Signers never log in. Each one gets a random link token; only its SHA-256 hash is stored.
 */

// "expired" is derived, so it is always correct without a background job.
export const STATUS_SQL = `CASE WHEN c.Status = N'incomplete' AND c.ExpiresAt < SYSUTCDATETIME() THEN N'expired' ELSE c.Status END`

export const METHOD_LABELS = {
  AADHAAR_OTP: 'Aadhaar eSign - OTP',
  AADHAAR_FINGERPRINT: 'Aadhaar eSign - Fingerprint',
  AADHAAR_FACE: 'Aadhaar eSign - Face Auth',
  CLICKWRAP: 'Clickwrap',
  SMART_ESIGN: 'Smart eSign',
  DSC_TOKEN: 'DSC Token',
}

// Told to signers in the invitation so they have what the method needs at hand
const METHOD_HINTS = {
  AADHAAR_OTP: 'Aadhaar eSign (OTP): keep your Aadhaar number and the mobile linked to it ready.',
  AADHAAR_FINGERPRINT: 'Aadhaar eSign (fingerprint): keep your Aadhaar number and a fingerprint scanner ready.',
  AADHAAR_FACE: 'Aadhaar eSign (face authentication): keep your Aadhaar number ready and use a device with a camera.',
  CLICKWRAP: 'Clickwrap: you will accept the document by typing your name and clicking "I agree".',
  SMART_ESIGN: 'Smart eSign: we will email you a one-time code to confirm it is you.',
  DSC_TOKEN: 'DSC token: plug in your USB signing token and keep its PIN ready.',
}
export function howToSign(methods) {
  const list = String(methods || '').split(',').filter((m) => METHOD_HINTS[m])
  if (!list.length) return ''
  if (list.length === 1) return `How you will sign: ${METHOD_HINTS[list[0]]}`
  return `You can sign with: ${list.map((m) => METHOD_LABELS[m]).join(', ')}.`
}

export const hashToken = (token) => crypto.createHash('sha256').update(String(token)).digest('hex')
export const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex')

// Where signing links point: APP_URL, else the frontend that made the request (if it is an allowed origin)
export function appUrl(req) {
  if (config.appUrl) return config.appUrl
  const origin = req?.get?.('origin')
  if (origin && config.corsOrigins.includes(origin)) return origin
  return config.corsOrigins[0] || 'http://localhost:5173'
}

const clientIp = (req) => (req?.ip || '').replace(/^::ffff:/, '').slice(0, 64) || null

// Records an audit-trail event and sends it to the organisation's webhook (after commit when inside a transaction).
// `link` is a fresh signing link to include in the webhook; it is never stored.
export async function logEvent(run, { contractId, signerOrder = null, event, detail = null, req, link = null }) {
  await run(
    `INSERT INTO ${t.ContractEvents} (ContractId, SignerOrder, Event, Detail, IpAddress) VALUES (@contractId, @signerOrder, @event, @detail, @ip)`,
    { contractId, signerOrder, event, detail: detail ? String(detail).slice(0, 500) : null, ip: clientIp(req) },
  )
  const emit = () => emitContractEvent({ contractId, event, signerOrder, detail, link })
  if (run.afterCommit) run.afterCommit(emit)
  else emit()
}

async function contractForMail(contractId) {
  const [c] = await query(
    `SELECT c.Id, c.Name, c.ExpiresAt, c.EmailSubject, c.SigningMethod, c.Notify, o.Name AS OrgName, u.Name AS SenderName, u.Email AS SenderEmail
     FROM ${t.Contracts} c
     JOIN ${t.Organisations} o ON o.Id = c.OrganisationId
     LEFT JOIN ${t.Users} u ON u.Id = c.CreatedBy
     WHERE c.Id = @contractId`,
    { contractId },
  )
  return c
}

// Gives one participant a fresh signing link and returns it; their older link stops working
export async function issueLink(contractId, order, req) {
  const token = crypto.randomBytes(32).toString('base64url')
  await query(`UPDATE ${t.ContractSigners} SET TokenHash = @hash WHERE ContractId = @contractId AND SignerOrder = @order`, {
    hash: hashToken(token),
    contractId,
    order,
  })
  return `${appUrl(req)}/sign/${token}`
}

/*
 * Gives one signer a fresh link (older links stop working) and emails it.
 * Returns { order, email, link, emailed, error }.
 */
export async function inviteSigner(contractId, order, req, { reminder = false } = {}) {
  const c = await contractForMail(contractId)
  const [s] = await query(`SELECT SignerOrder, Name, Email, Kind, COALESCE(Methods, Method) AS Methods FROM ${t.ContractSigners} WHERE ContractId = @contractId AND SignerOrder = @order`, {
    contractId,
    order,
  })
  if (!c || !s) throw new Error('Signer not found')

  const link = await issueLink(contractId, order, req)
  await query(`UPDATE ${t.ContractSigners} SET InvitedAt = COALESCE(InvitedAt, SYSUTCDATETIME()) WHERE ContractId = @contractId AND SignerOrder = @order`, {
    contractId,
    order,
  })
  const result = { order, email: s.Email, link, emailed: false, error: null }
  try {
    result.emailed = await sendSigningInvite({
      to: s.Email,
      name: s.Name,
      contractId: c.Id,
      contractName: c.Name,
      orgName: c.OrgName,
      senderName: c.SenderName,
      link,
      expiresAt: c.ExpiresAt,
      subject: c.EmailSubject,
      review: s.Kind === 'reviewer',
      howToSign: s.Kind === 'reviewer' ? '' : howToSign(s.Methods),
    })
    if (!result.emailed) result.error = 'Email is not set up on the server (SMTP_HOST is empty), so the link was only printed in the backend console.'
  } catch (err) {
    // The mailer has logged the details; the sender can still copy the link from the contract page
    result.error = err.message
  }
  await logEvent(query, {
    contractId,
    signerOrder: order,
    event: reminder ? 'reminded' : 'invited',
    detail: result.emailed ? `Invitation emailed to ${s.Email}` : `Invitation to ${s.Email} not emailed: ${result.error}`,
    req,
    link,
  })
  return result
}

// Contracts created with notify 'none': the API caller already holds every link, so only mark the turn
async function markReady(contractId, order, req) {
  const rows = await query(
    `UPDATE ${t.ContractSigners} SET InvitedAt = SYSUTCDATETIME() OUTPUT inserted.Email
     WHERE ContractId = @contractId AND SignerOrder = @order AND InvitedAt IS NULL`,
    { contractId, order },
  )
  if (rows.length) {
    await logEvent(query, { contractId, signerOrder: order, event: 'invited', detail: `Ready for ${rows[0].Email}; the link is delivered by the API caller`, req })
  }
  return { order, email: rows[0]?.Email ?? null, link: null, emailed: false, error: null }
}

/*
 * Invites whoever may act now and has not been invited yet. Reviewers come first: signers are
 * only invited once every reviewer has approved.
 * sequential -> the first one who has not finished; parallel -> everyone in the current stage.
 */
export async function inviteNext(contractId, req) {
  const [c] = await query(`SELECT SigningMethod, Notify, ${STATUS_SQL} AS Status FROM ${t.Contracts} c WHERE c.Id = @contractId`, { contractId })
  if (!c || c.Status !== 'incomplete') return []
  const pending = await query(
    `SELECT SignerOrder, InvitedAt, Kind FROM ${t.ContractSigners} WHERE ContractId = @contractId AND Signed = 0 ORDER BY SignerOrder`,
    { contractId },
  )
  const reviewing = pending.filter((s) => s.Kind === 'reviewer')
  const stage = reviewing.length ? reviewing : pending
  const due = c.SigningMethod === 'parallel' ? stage : stage.slice(0, 1)
  const results = []
  for (const s of due.filter((x) => !x.InvitedAt)) {
    results.push(c.Notify === 'none' ? await markReady(contractId, s.SignerOrder, req) : await inviteSigner(contractId, s.SignerOrder, req))
  }
  return results
}

/* ---------------- Signed PDF ---------------- */

// Standard PDF fonts only cover Latin-1; anything else is replaced so drawing never fails
// PDF standard fonts only cover Latin-1: common punctuation is mapped to plain equivalents, anything else becomes '?'
const safe = (s) =>
  String(s ?? '')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .replace(/[\u2018\u2019\u201A\u2032]/g, "'")
    .replace(/[\u201C\u201D\u201E\u2033]/g, '"')
    .replace(/\u2026/g, '...')
    .replace(/[\u2022\u2023\u25CF]/g, '\u00B7')
    .replace(/[\u00A0\u2000-\u200B\u202F]/g, ' ')
    .replace(/[^\x20-\x7E\xA0-\xFF]/g, '?')
const fmt = (d) => (d ? `${new Date(d).toISOString().slice(0, 16).replace('T', ' ')} UTC` : '-')

function dataUrlToBytes(dataUrl) {
  const m = /^data:image\/png;base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl || '')
  return m ? Buffer.from(m[1], 'base64') : null
}

export async function loadForPdf(contractId, includeSignedHash = false) {
  const [c] = await query(
    `SELECT c.Id, c.Name, c.WorkflowName, c.SigningMethod, c.Status, c.Estamping, c.CreatedAt, c.CompletedAt, c.BoxesJson, c.ParticipantsJson,
            o.Name AS OrgName, u.Name AS SenderName, u.Email AS SenderEmail
     FROM ${t.Contracts} c
     JOIN ${t.Organisations} o ON o.Id = c.OrganisationId
     LEFT JOIN ${t.Users} u ON u.Id = c.CreatedBy
     WHERE c.Id = @contractId`,
    { contractId },
  )
  const signers = await query(
    `SELECT SignerOrder, RoleId, Kind, Name, Email, Phone, Method, SignedMethod, Verification, VerificationJson, LocationJson, LocationAddress, PhotoImage, Signed, SignedAt, DeclinedAt, DeclineReason, InvitedAt, ViewedAt, SignatureImage, SignatureType, SignedIp, SignedUserAgent, ReviewComment
     FROM ${t.ContractSigners} WHERE ContractId = @contractId ORDER BY SignerOrder`,
    { contractId },
  )
  const events = await query(
    `SELECT SignerOrder, Event, Detail, IpAddress, CreatedAt FROM ${t.ContractEvents} WHERE ContractId = @contractId ORDER BY CreatedAt, Id`,
    { contractId },
  )
  const [original] = await query(`SELECT FileName, Sha256, Data FROM ${t.ContractDocuments} WHERE ContractId = @contractId AND Kind = N'original'`, {
    contractId,
  })
  const [signed] = includeSignedHash
    ? await query(`SELECT Sha256 FROM ${t.ContractDocuments} WHERE ContractId = @contractId AND Kind = N'signed'`, { contractId })
    : []
  return { c, signers, events, original, signed }
}

// Draws each signature into its boxes and adds the existing footer to every document page.
// partial: a copy of a contract that is still being signed - only the signatures given so far,
// no organisation stamp (that belongs to completion) and every page marked as an in-progress copy.
export async function buildSignedPdf(contractId, { partial = false } = {}) {
  const { c, signers, original } = await loadForPdf(contractId)
  if (!c || !original) throw new Error('The contract document is missing')

  const pdf = await PDFDocument.load(original.Data, { ignoreEncryption: true })
  const font = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  const grey = rgb(0.42, 0.4, 0.5)
  const brand = rgb(0.31, 0.27, 0.9)

  const boxes = JSON.parse(c.BoxesJson || '[]')
  const participants = JSON.parse(c.ParticipantsJson || '[]')
  const byRole = new Map(signers.map((s) => [s.RoleId, s]))
  const images = new Map()
  for (const s of signers) {
    const bytes = dataUrlToBytes(s.SignatureImage)
    if (bytes) images.set(s.SignerOrder, await pdf.embedPng(bytes))
  }

  const pages = pdf.getPages()
  for (const box of boxes) {
    const page = pages[box.page - 1]
    if (!page) continue
    // Boxes are fractions of the page as displayed, measured from the top-left corner
    const crop = page.getCropBox()
    const w = box.w * crop.width
    const h = box.h * crop.height
    const x = crop.x + box.x * crop.width
    const y = crop.y + (1 - box.y - box.h) * crop.height
    const caption = Math.max(4.5, Math.min(7, h * 0.16))

    const signer = byRole.get(box.owner)
    const participant = participants.find((p) => p.id === box.owner)
    if (signer && images.has(signer.SignerOrder)) {
      const img = images.get(signer.SignerOrder)
      const areaH = h - caption * 1.6
      const scale = Math.min((w * 0.94) / img.width, (areaH * 0.94) / img.height)
      const iw = img.width * scale
      const ih = img.height * scale
      page.drawImage(img, { x: x + (w - iw) / 2, y: y + caption * 1.5 + (areaH - ih) / 2, width: iw, height: ih })
      page.drawText(safe(`${signer.Name} - ${fmt(signer.SignedAt)}`), { x: x + 2, y: y + caption * 0.4, size: caption, font, color: grey, maxWidth: w - 4 })
    } else if (participant?.kind === 'auto' && !partial) {
      const size = Math.max(5, Math.min(9, h * 0.2))
      page.drawText(safe(`Digitally signed by ${c.OrgName}`), { x: x + 3, y: y + h / 2 + 1, size, font: bold, color: brand, maxWidth: w - 6 })
      page.drawText(safe(fmt(c.CompletedAt || new Date())), { x: x + 3, y: y + h / 2 - size - 1, size: size * 0.85, font, color: grey, maxWidth: w - 6 })
    }
  }

  for (const [i, page] of pages.entries()) {
    const crop = page.getCropBox()
    const label = partial
      ? `Contract ${c.Id} - in progress, signatures so far - copy generated ${fmt(new Date())} - page ${i + 1} of ${pages.length}`
      : `Contract ${c.Id} - signed electronically - page ${i + 1} of ${pages.length}`
    page.drawText(safe(label), {
      x: crop.x + 18,
      y: crop.y + 8,
      size: 6,
      font,
      color: grey,
    })
  }

  return Buffer.from(await pdf.save())
}

// Renders the existing completion certificate and audit history into its own PDF.
const fullTimestamp = (date) => (date ? `${new Date(date).toISOString().slice(0, 19).replace('T', ' ')} UTC` : null)

function auditWrap(value, font, size, width) {
  const lines = []
  let line = ''
  for (const word of safe(value).split(/\s+/).filter(Boolean)) {
    let remaining = word
    while (font.widthOfTextAtSize(remaining, size) > width) {
      let end = 1
      while (end < remaining.length && font.widthOfTextAtSize(remaining.slice(0, end + 1), size) <= width) end += 1
      const piece = remaining.slice(0, end)
      if (line) {
        lines.push(line)
        line = ''
      }
      lines.push(piece)
      remaining = remaining.slice(end)
    }
    if (line && font.widthOfTextAtSize(`${line} ${remaining}`, size) > width) {
      lines.push(line)
      line = remaining
    } else {
      line = line ? `${line} ${remaining}` : remaining
    }
  }
  if (line) lines.push(line)
  return lines.length ? lines : ['']
}

async function loadAuditLogo(pdf) {
  if (!config.auditTrail.logoUrl) return null
  try {
    const response = await fetch(config.auditTrail.logoUrl, { signal: AbortSignal.timeout(5000) })
    if (!response.ok) throw new Error(`Logo server returned HTTP ${response.status}`)
    const contentType = response.headers.get('content-type')?.toLowerCase() || ''
    const size = Number(response.headers.get('content-length')) || 0
    if (size > 2 * 1024 * 1024) throw new Error('Logo exceeds the 2 MB limit')
    const reader = response.body.getReader()
    const chunks = []
    let total = 0
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.length
      if (total > 2 * 1024 * 1024) {
        await reader.cancel()
        throw new Error('Logo exceeds the 2 MB limit')
      }
      chunks.push(Buffer.from(value))
    }
    const bytes = Buffer.concat(chunks, total)
    if (contentType.includes('image/png') || bytes.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]))) return await pdf.embedPng(bytes)
    if (contentType.includes('image/jpeg') || contentType.includes('image/jpg') || (bytes[0] === 0xff && bytes[1] === 0xd8)) return await pdf.embedJpg(bytes)
    throw new Error('Logo must be a PNG or JPEG image')
  } catch (err) {
    console.warn(`[signing] audit trail logo could not be loaded: ${err.message}`)
    return null
  }
}

function auditBrowser(userAgent) {
  if (!userAgent) return null
  const browserVersion = [/Edg\/([\d.]+)/, /OPR\/([\d.]+)/, /Firefox\/([\d.]+)/, /Chrome\/([\d.]+)/, /Version\/([\d.]+).*Safari/]
    .map((pattern) => pattern.exec(userAgent)?.[1])
  const browser = browserVersion[0] ? `Edge ${browserVersion[0]}` : browserVersion[1] ? `Opera ${browserVersion[1]}` :
    browserVersion[2] ? `Firefox ${browserVersion[2]}` : browserVersion[3] ? `Chrome ${browserVersion[3]}` :
      browserVersion[4] ? `Safari ${browserVersion[4]}` : null
  const os = /Windows NT/.test(userAgent) ? 'Windows' : /Android/.test(userAgent) ? 'Android' :
    /iPhone|iPad|iPod/.test(userAgent) ? 'iOS' : /Mac OS X/.test(userAgent) ? 'macOS' : /Linux/.test(userAgent) ? 'Linux' : null
  return [browser, os].filter(Boolean).join(' / ') || null
}

// Branded, paginated rendering of the stored completion and audit evidence.
// export async function buildAuditTrailPdf(contractId) {
//   const { c, signers, original, signed } = await loadForPdf(contractId, true)
//   if (!c || !original) throw new Error('The contract document is missing')

//   const pdf = await PDFDocument.create()
//   const font = await pdf.embedFont(StandardFonts.Helvetica)
//   const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
//   const logo = await loadAuditLogo(pdf)
//   const ink = rgb(0.12, 0.15, 0.2)
//   const muted = rgb(0.38, 0.42, 0.49)
//   const brand = rgb(0.16, 0.31, 0.53)
//   const pale = rgb(0.94, 0.97, 0.99)
//   const border = rgb(0.84, 0.87, 0.91)
//   const images = new Map()
//   for (const signer of signers) {
//     const bytes = dataUrlToBytes(signer.SignatureImage)
//     if (!bytes) continue
//     try {
//       images.set(signer.SignerOrder, await pdf.embedPng(bytes))
//     } catch {
//       console.warn(`[signing] signature image could not be embedded for contract ${contractId}, signer order ${signer.SignerOrder}`)
//     }
//   }

//   const W = 595
//   const H = 842
//   const left = 46
//   const right = W - 46
//   const bottom = 58
//   const labelX = left + 10
//   const valueX = left + 152
//   const valueWidth = right - valueX - 10
//   const rowLeading = 11.5
//   const pages = []
//   let page
//   let y

//   const newPage = () => {
//     page = pdf.addPage([W, H])
//     pages.push(page)
//     if (logo) {
//       const scale = Math.min(132 / logo.width, 36 / logo.height)
//       const width = logo.width * scale
//       const height = logo.height * scale
//       page.drawImage(logo, { x: left, y: 790, width, height })
//       if (config.auditTrail.subtitle) page.drawText(safe(config.auditTrail.subtitle), { x: left, y: 776, size: 8.5, font, color: muted })
//     } else if (config.auditTrail.subtitle) {
//       page.drawText(safe(config.auditTrail.subtitle), { x: left, y: 794, size: 9, font: bold, color: brand })
//     }
//     const title = 'AUDIT TRAIL'
//     page.drawText(title, { x: right - bold.widthOfTextAtSize(title, 17), y: 801, size: 17, font: bold, color: brand })
//     page.drawLine({ start: { x: left, y: 760 }, end: { x: right, y: 760 }, thickness: 0.75, color: border })
//     y = 742
//   }
//   const space = (height) => {
//     if (y - height < bottom) newPage()
//   }
//   const section = (title) => {
//     space(32)
//     page.drawText(safe(title), { x: left, y, size: 12, font: bold, color: brand })
//     y -= 6
//     page.drawLine({ start: { x: left, y }, end: { x: right, y }, thickness: 0.5, color: border })
//     y -= 14
//   }
//   const available = (value) => value !== null && value !== undefined && String(value).trim() !== ''
//   const parseJson = (value) => {
//     try {
//       return value ? JSON.parse(value) : null
//     } catch {
//       return null
//     }
//   }

//   newPage()
//   section('Document Information')
//   const sender = [c.SenderName, c.SenderEmail ? `(${c.SenderEmail})` : null, c.OrgName].filter(Boolean).join(' - ')
//   const metadata = [
//     ['Document Name', c.Name],
//     ['Document ID / Contract ID', c.Id],
//     ['Workflow Name', c.WorkflowName],
//     ['Document Hash (SHA-256)', signed?.Sha256],
//     ['Status', c.Status],
//     ['Sent By', sender],
//     ['Signing Order', c.SigningMethod === 'parallel' ? 'Parallel' : c.SigningMethod === 'sequential' ? 'Sequential' : null],
//     ['Created Date and Time', fullTimestamp(c.CreatedAt)],
//     ['Completed Date and Time', fullTimestamp(c.CompletedAt)],
//     ['Original Document Name', original.FileName],
//     ['Original Document SHA-256', original.Sha256],
//     ['Stamp Details', c.Estamping],
//   ].filter(([, value]) => available(value))

//   for (const [label, value] of metadata) {
//     const lines = auditWrap(value, font, 9, valueWidth)
//     const height = Math.max(19, lines.length * rowLeading + 7)
//     space(height)
//     lines.forEach((line, index) => {
//       const baseline = y - 10 - index * rowLeading
//       if (index === 0) page.drawText(safe(label), { x: labelX, y: baseline, size: 8.2, font: bold, color: muted })
//       page.drawText(line, { x: valueX, y: baseline, size: 9, font, color: ink })
//     })
//     y -= height
//     page.drawLine({ start: { x: left, y: y + 3 }, end: { x: right, y: y + 3 }, thickness: 0.35, color: border })
//     y -= 3
//   }

//   const about = 'This audit trail provides a record of the electronic signing process, including document information, participant identities, verification details and signing timestamps.'
//   const aboutLines = auditWrap(about, font, 9, right - left - 28)
//   const aboutHeight = 32 + aboutLines.length * 11
//   space(aboutHeight + 12)
//   page.drawRectangle({ x: left, y: y - aboutHeight + 4, width: right - left, height: aboutHeight, color: pale })
//   page.drawText('About the Audit Trail', { x: left + 12, y: y - 13, size: 10, font: bold, color: brand })
//   aboutLines.forEach((line, index) => page.drawText(line, { x: left + 12, y: y - 29 - index * 11, size: 9, font, color: ink }))
//   y -= aboutHeight + 12

//   section('Participants')
//   const participants = signers.map((s, index) => ({ ...s, serial: index + 1, role: s.Kind === 'reviewer' ? 'Reviewer' : 'Signer' }))
//   if (c.SenderName || c.SenderEmail) {
//     const senderParticipant = participants.find((s) => s.Email?.toLowerCase() === c.SenderEmail?.toLowerCase())
//     if (senderParticipant) senderParticipant.role += ' / Invitation Sender'
//     else participants.push({ serial: participants.length + 1, Name: c.SenderName, Email: c.SenderEmail, Kind: 'sender', role: 'Invitation Sender' })
//   }

//   for (const participant of participants) {
//     const method = participant.SignedMethod ?? participant.Method
//     const signatureType = participant.SignatureType === 'stamp' ? 'Generated' : participant.SignatureType === 'type' ? 'Typed' : participant.SignatureType === 'draw' ? 'Drawn' : null
//     const location = parseJson(participant.LocationJson)
//     const evidence = parseJson(participant.VerificationJson)
//     const certificate = evidence?.certificate
//     const locationText = location && available(location.lat) && available(location.lng)
//       ? `${location.lat}, ${location.lng}${location.accuracy != null ? ` (accuracy ${location.accuracy} m)` : ''}`
//       : null
//     const details = [
//       ['Email', participant.Email],
//       ['Phone', participant.Phone],
//       ['Role', participant.role],
//       ['Signing Method', method ? (METHOD_LABELS[method] ?? method) : null],
//       ['Signature Type', signatureType],
//       ['Verification Method / Status', participant.Verification],
//       ['Participant Status', participant.Kind === 'sender' ? null : participant.DeclinedAt ? (participant.Kind === 'reviewer' ? 'Rejected' : 'Declined') : participant.Signed ? (participant.Kind === 'reviewer' ? 'Approved' : 'Signed') : 'Pending'],
//       ['Invitation Date', fullTimestamp(participant.InvitedAt)],
//       ['Viewed Date', fullTimestamp(participant.ViewedAt)],
//       [participant.Kind === 'reviewer' ? 'Approved Date' : 'Signed Date', fullTimestamp(participant.SignedAt)],
//       ['IP Address', participant.SignedIp],
//       ['Browser / Operating System', auditBrowser(participant.SignedUserAgent)],
//       ['Device Details', participant.SignedUserAgent],
//       ['Review Comment', participant.ReviewComment],
//       ['Decline Reason', participant.DeclineReason],
//       ['Location', locationText],
//       ['Location Address', participant.LocationAddress],
//       ['Certificate Subject', certificate?.subject],
//       ['Certificate Issuer', certificate?.issuer],
//       ['Certificate Serial', certificate?.serial],
//       ['Certificate Valid Until', certificate?.validTo],
//     ].filter(([, value]) => available(value))
//     const rows = details.map(([label, value]) => ({ label, lines: auditWrap(value, font, 8.6, valueWidth) }))
//     const signature = images.get(participant.SignerOrder)
//     let photo = null
//     if (participant.PhotoImage) {
//       try {
//         photo = await pdf.embedJpg(Buffer.from(participant.PhotoImage.split(',')[1] ?? '', 'base64'))
//       } catch {
//         console.warn(`[signing] a live photo could not be embedded for contract ${contractId}`)
//       }
//     }
//     const imageSize = (image, maxWidth, maxHeight) => {
//       if (!image) return null
//       const scale = Math.min(maxWidth / image.width, maxHeight / image.height)
//       return { width: image.width * scale, height: image.height * scale }
//     }
//     const signatureSize = imageSize(signature, 145, 44)
//     const photoSize = imageSize(photo, 100, 54)
//     const headingText = `Participant ${participant.serial}${available(participant.Name) ? ` - ${participant.Name}` : ''}`
//     const headingLines = auditWrap(headingText, bold, 9.5, right - left - 24)
//     const headingHeight = headingLines.length * 12 + 11
//     const estimatedHeight = headingHeight + rows.reduce((height, row) => height + Math.max(rowLeading, row.lines.length * rowLeading) + 8, 0) +
//       (signatureSize ? Math.max(16, signatureSize.height) + 11 : 0) + (photoSize ? Math.max(16, photoSize.height) + 11 : 0) + 12
//     if (estimatedHeight <= 742 - bottom && y - estimatedHeight < bottom) newPage()

//     const participantHeading = (continued = false) => {
//       const text = continued ? `${headingText} (continued)` : headingText
//       const lines = auditWrap(text, bold, 9.5, right - left - 24)
//       const height = lines.length * 12 + 11
//       if (y - height < bottom) newPage()
//       page.drawRectangle({ x: left, y: y - height + 4, width: right - left, height, color: pale })
//       lines.forEach((line, index) => page.drawText(line, { x: left + 10, y: y - 10 - index * 12, size: 9.5, font: bold, color: brand }))
//       y -= height + 2
//     }
//     participantHeading()

//     for (const row of rows) {
//       const rowHeight = Math.max(rowLeading, row.lines.length * rowLeading) + 8
//       if (rowHeight <= 742 - bottom && y - rowHeight < bottom) {
//         newPage()
//         participantHeading(true)
//       }
//       y -= 3
//       for (let index = 0; index < row.lines.length; index += 1) {
//         if (y - rowLeading < bottom) {
//           newPage()
//           participantHeading(true)
//           page.drawText(`${safe(row.label)} (continued)`, { x: labelX, y: y - 9, size: 8.2, font: bold, color: muted })
//         } else if (index === 0) {
//           page.drawText(safe(row.label), { x: labelX, y: y - 9, size: 8.2, font: bold, color: muted })
//         }
//         page.drawText(row.lines[index], { x: valueX, y: y - 9, size: 8.6, font, color: ink })
//         y -= rowLeading
//       }
//       y -= 5
//       page.drawLine({ start: { x: left + 8, y }, end: { x: right - 8, y }, thickness: 0.25, color: border })
//     }

//     for (const [label, image, size] of [
//       ['Signature Image', signature, signatureSize],
//       ['Live Photo Evidence', photo, photoSize],
//     ]) {
//       if (!image || !size) continue
//       const height = Math.max(16, size.height) + 11
//       if (y - height < bottom) {
//         newPage()
//         participantHeading(true)
//       }
//       page.drawText(label, { x: labelX, y: y - 9, size: 8.2, font: bold, color: muted })
//       page.drawImage(image, { x: valueX, y: y - size.height + 2, width: size.width, height: size.height })
//       y -= height
//     }

//     if (y - 10 >= bottom) {
//       y -= 5
//       page.drawLine({ start: { x: left, y }, end: { x: right, y }, thickness: 0.5, color: border })
//       y -= 12
//     } else {
//       y = bottom
//     }
//   }

//   pages.forEach((pdfPage, index) => {
//     pdfPage.drawLine({ start: { x: left, y: 43 }, end: { x: right, y: 43 }, thickness: 0.55, color: border })
//     const footer = `${config.auditTrail.subtitle || 'Jayam Solutions Ltd'} | Digitally generated Audit Trail | Document ${safe(c.Id)}`
//     pdfPage.drawText(footer, { x: left, y: 28, size: 6.8, font, color: muted, maxWidth: 400 })
//     const pageNumber = `Page ${index + 1} of ${pages.length}`
//     pdfPage.drawText(pageNumber, { x: right - font.widthOfTextAtSize(pageNumber, 7), y: 28, size: 7, font, color: muted })
//   })
//   return Buffer.from(await pdf.save())
// }

// Converts a stored PNG/JPEG to greyscale (alpha kept) so the whole report is strictly black and white.
// Falls back to the original bytes if `sharp` is unavailable, so PDF generation never fails because of it.
export async function toGrayscaleBytes(bytes) {
  try {
    const { default: sharp } = await import('sharp')
    return new Uint8Array(await sharp(Buffer.from(bytes)).grayscale().png().toBuffer())
  } catch {
    return new Uint8Array(bytes)
  }
}
const embedImage = async (doc, bytes) => (bytes[0] === 0x89 && bytes[1] === 0x50 ? doc.embedPng(bytes) : doc.embedJpg(bytes))

// Fingerprint glyph (Lucide "fingerprint", ISC licence) on a 24x24 grid, drawn as stroked SVG paths
const FINGERPRINT_PATHS = [
  'M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4',
  'M14 13.12c0 2.38 0 6.38-1 8.88',
  'M17.29 21.02c.12-.6.43-2.3.5-3.02',
  'M2 12a10 10 0 0 1 18-6',
  'M2 16h.01',
  'M21.8 16c.2-2 .131-5.354 0-6',
  'M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2',
  'M8.65 22c.21-.66.45-1.32.57-2',
  'M9 6.8a6 6 0 0 1 9 5.2v2',
]

// Audit trail colours (match the web app: blue / slate, green-amber-red for status)
const AT = {
  blue: rgb(0.114, 0.306, 0.847),
  blueDark: rgb(0.118, 0.227, 0.541),
  blueMid: rgb(0.231, 0.51, 0.965),
  blueSoft: rgb(0.937, 0.961, 1),
  blueLine: rgb(0.749, 0.835, 0.996),
  ink: rgb(0.059, 0.09, 0.165),
  text: rgb(0.2, 0.255, 0.333),
  muted: rgb(0.392, 0.455, 0.545),
  line: rgb(0.886, 0.91, 0.941),
  panel: rgb(0.973, 0.98, 0.988),
  white: rgb(1, 1, 1),
  green: rgb(0.086, 0.502, 0.239),
  greenDot: rgb(0.086, 0.639, 0.29),
  greenSoft: rgb(0.863, 0.988, 0.906),
  amber: rgb(0.706, 0.325, 0.035),
  amberSoft: rgb(0.996, 0.953, 0.78),
  red: rgb(0.745, 0.071, 0.235),
  redSoft: rgb(1, 0.894, 0.902),
  violet: rgb(0.486, 0.227, 0.929),
}

const EVENT_LABELS = {
  created: 'Contract created',
  invited: 'Invited',
  viewed: 'Viewed',
  approved: 'Approved',
  signed: 'Signed',
  rejected: 'Rejected',
  declined: 'Declined',
  completed: 'Completed',
  cancelled: 'Cancelled',
  reminded: 'Reminder sent',
  link_reissued: 'Link reissued',
}

// Loads the stored evidence and renders the audit trail PDF.
export async function buildAuditTrailPdf(contractId) {
  const data = await loadForPdf(contractId, true)
  if (!data.c || !data.original) throw new Error('The contract document is missing')
  return renderAuditTrailPdf(data, contractId)
}

/*
 * Audit Trail / Certificate of Completion, A4:
 *   blue header band - document summary - key facts - integrity hashes - one card per participant
 *   (timeline | details | method & proof with face scan or fingerprint, live photo, signature) - activity history.
 * Pure rendering: everything it shows comes from `data`, so it can be exercised without a database.
 */
export async function renderAuditTrailPdf({ c, signers, events = [], original, signed }, contractId = c?.Id) {
  const pdf = await PDFDocument.create()
  pdf.setTitle(safe(`Audit Trail - ${c.Name}`))
  pdf.setSubject('Audit Trail / Certificate of Completion')
  pdf.setProducer('Esign Builder')
  const sans = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  const mono = await pdf.embedFont(StandardFonts.Courier)
  const logo = await loadAuditLogo(pdf)

  const W = 595
  const H = 842
  const left = 40
  const right = W - 40
  const width = right - left
  const bottom = 62
  const pages = []
  let page
  let y

  const available = (value) => value !== null && value !== undefined && String(value).trim() !== ''
  const parseJson = (value) => {
    try {
      return value ? JSON.parse(value) : null
    } catch {
      return null
    }
  }
  const wrap = (value, fnt, size, maxWidth) => {
    const out = []
    for (const paragraph of safe(String(value ?? '')).replace(/\r/g, '').split('\n')) {
      let line = ''
      for (const word of paragraph.split(/\s+/).filter(Boolean)) {
        const candidate = line ? `${line} ${word}` : word
        if (fnt.widthOfTextAtSize(candidate, size) <= maxWidth) {
          line = candidate
          continue
        }
        if (line) out.push(line)
        let rest = word
        while (fnt.widthOfTextAtSize(rest, size) > maxWidth) {
          let n = rest.length - 1
          while (n > 1 && fnt.widthOfTextAtSize(rest.slice(0, n), size) > maxWidth) n -= 1
          out.push(rest.slice(0, n))
          rest = rest.slice(n)
        }
        line = rest
      }
      out.push(line)
    }
    return out.length ? out : ['']
  }
  const fit = (image, maxW, maxH) => {
    const scale = Math.min(maxW / image.width, maxH / image.height, 1)
    return { width: image.width * scale, height: image.height * scale }
  }
  const text = (value, x, top, size, fnt = sans, color = AT.text, opts = {}) =>
    page.drawText(safe(value), { x, y: top - size, size, font: fnt, color, ...opts })
  // Rounded rectangle whose top-left corner is (x, top)
  const box = (x, top, w, h, { r = 8, fill, stroke, strokeWidth = 0.8, opacity } = {}) => {
    const rr = Math.min(r, w / 2, h / 2)
    page.drawSvgPath(
      `M${rr} 0 H${w - rr} A${rr} ${rr} 0 0 1 ${w} ${rr} V${h - rr} A${rr} ${rr} 0 0 1 ${w - rr} ${h} H${rr} A${rr} ${rr} 0 0 1 0 ${h - rr} V${rr} A${rr} ${rr} 0 0 1 ${rr} 0 Z`,
      { x, y: top, color: fill, borderColor: stroke, borderWidth: stroke ? strokeWidth : 0, opacity, borderOpacity: opacity },
    )
  }
  const pill = (label, x, top, fg, bg, { size = 7, align = 'left', border } = {}) => {
    const t = safe(label).toUpperCase()
    const w = bold.widthOfTextAtSize(t, size) + 14
    const px = align === 'right' ? x - w : x
    box(px, top, w, size + 8, { r: (size + 8) / 2, fill: bg, stroke: border })
    page.drawText(t, { x: px + 7, y: top - size - 3.2, size, font: bold, color: fg })
    return w
  }
  const initials = (name) =>
    safe(name || '?')
      .split(/\s+/)
      .filter(Boolean)
      .map((w) => w[0])
      .slice(0, 2)
      .join('')
      .toUpperCase()

  // ---------- Page chrome ----------
  const generatedAt = fullTimestamp(new Date())
  const docStatus = String(c.Status || '').toLowerCase()
  const statusTone =
    docStatus === 'completed' ? [AT.green, AT.greenSoft] : docStatus === 'incomplete' ? [AT.amber, AT.amberSoft] : [AT.red, AT.redSoft]
  const statusLabel = docStatus === 'incomplete' ? 'In progress' : c.Status ? c.Status.charAt(0).toUpperCase() + c.Status.slice(1) : 'Unknown'

  const newPage = () => {
    page = pdf.addPage([W, H])
    pages.push(page)
    const first = pages.length === 1
    const bandH = first ? 104 : 52
    page.drawRectangle({ x: 0, y: H - bandH, width: W, height: bandH, color: AT.blue })
    page.drawRectangle({ x: 0, y: H - bandH, width: W, height: 4, color: AT.blueDark })
    page.drawCircle({ x: W - 70, y: H - 8, size: first ? 92 : 50, color: AT.blueMid, opacity: 0.45 })
    page.drawCircle({ x: W - 150, y: H - bandH + 6, size: first ? 40 : 22, color: AT.blueMid, opacity: 0.3 })
    let titleX = left
    if (logo) {
      const tile = first ? 46 : 30
      box(left, H - (bandH - tile) / 2, tile, tile, { r: 9, fill: AT.white })
      const s = fit(logo, tile - 10, tile - 10)
      page.drawImage(logo, { x: left + (tile - s.width) / 2, y: H - (bandH - tile) / 2 - tile + (tile - s.height) / 2, width: s.width, height: s.height })
      titleX = left + tile + 12
    }
    if (first) {
      text('AUDIT TRAIL', titleX, H - 26, 8.5, bold, AT.blueLine, { characterSpacing: 1.5 })
      text('Certificate of Completion', titleX, H - 40, 20, bold, AT.white)
      text(c.Name, titleX, H - 66, 10, sans, AT.blueSoft, { maxWidth: right - titleX - 150 })
      pill(statusLabel, right, H - 28, statusTone[0], statusTone[1], { size: 8, align: 'right' })
      const gen = `Generated ${generatedAt}`
      text(gen, right - sans.widthOfTextAtSize(safe(gen), 7.5), H - 52, 7.5, sans, AT.blueSoft)
      const org = config.auditTrail.subtitle || c.OrgName
      if (org) text(org, right - sans.widthOfTextAtSize(safe(org), 7.5), H - 64, 7.5, sans, AT.blueLine)
      y = H - bandH - 26
    } else {
      text('Audit Trail', titleX, H - 18, 12, bold, AT.white)
      text(c.Name, titleX, H - 34, 8, sans, AT.blueSoft, { maxWidth: right - titleX - 140 })
      pill(statusLabel, right, H - 18, statusTone[0], statusTone[1], { size: 7, align: 'right' })
      y = H - bandH - 22
    }
  }
  const ensure = (needed) => {
    if (y - needed < bottom) newPage()
  }
  // A heading never sits alone at the foot of a page: `keepWith` reserves room for what follows it
  const section = (title, subtitle, keepWith = 0) => {
    ensure((subtitle ? 34 : 24) + keepWith)
    page.drawRectangle({ x: left, y: y - 14, width: 3.5, height: 14, color: AT.blue })
    text(title, left + 10, y - 1, 12, bold, AT.ink)
    if (subtitle) text(subtitle, left + 10, y - 17, 8, sans, AT.muted, { maxWidth: width - 10 })
    y -= subtitle ? 34 : 24
  }

  newPage()

  // ---------- Key facts strip ----------
  const signerRows = signers.filter((s) => s.Kind !== 'reviewer')
  const signedCount = signerRows.filter((s) => s.Signed).length
  const methodsUsed = [...new Set(signers.map((s) => s.SignedMethod).filter(Boolean))].map((m) => METHOD_LABELS[m] ?? m)
  const turnaround =
    c.CompletedAt && c.CreatedAt
      ? (() => {
          const ms = new Date(c.CompletedAt) - new Date(c.CreatedAt)
          const h = ms / 3600000
          return h < 1 ? `${Math.max(1, Math.round(ms / 60000))} min` : h < 48 ? `${Math.round(h)} h` : `${Math.round(h / 24)} days`
        })()
      : '-'
  const facts = [
    ['Participants', String(signers.length), AT.blue],
    ['Signatures', `${signedCount} / ${signerRows.length}`, AT.green],
    ['Turnaround', turnaround, AT.violet],
    ['Signing order', c.SigningMethod === 'parallel' ? 'Parallel' : c.SigningMethod === 'sequential' ? 'Sequential' : '-', AT.blueDark],
  ]
  const factW = (width - 3 * 10) / 4
  facts.forEach(([label, value, color], i) => {
    const x = left + i * (factW + 10)
    box(x, y, factW, 50, { r: 10, fill: AT.white, stroke: AT.line })
    page.drawRectangle({ x: x + 12, y: y - 13, width: 18, height: 2.5, color })
    text(label.toUpperCase(), x + 12, y - 18, 6.8, bold, AT.muted, { characterSpacing: 0.6 })
    text(value, x + 12, y - 30, 13, bold, AT.ink, { maxWidth: factW - 20 })
  })
  y -= 66

  // ---------- Document summary: two-column fields ----------
  section('Document summary')
  const sender = [c.SenderName, c.SenderEmail ? `(${c.SenderEmail})` : null].filter(Boolean).join(' ')
  const fields = [
    ['Document name', c.Name],
    ['Document / Contract ID', c.Id],
    ['Workflow', c.WorkflowName],
    ['Status', statusLabel],
    ['Sent by', sender],
    ['Organisation', c.OrgName],
    ['Created', fullTimestamp(c.CreatedAt)],
    ['Completed', fullTimestamp(c.CompletedAt)],
    ['Original file', original.FileName],
    ['eStamp details', c.Estamping],
  ].filter(([, v]) => available(v))
  const colW = (width - 28 - 16) / 2
  const fieldRows = []
  for (let i = 0; i < fields.length; i += 2) fieldRows.push(fields.slice(i, i + 2))
  const rowHeights = fieldRows.map((row) => Math.max(...row.map(([, v]) => wrap(v, sans, 9.2, colW).length)) * 11.5 + 18)
  const summaryH = rowHeights.reduce((a, b) => a + b, 0) + 16
  ensure(summaryH)
  box(left, y, width, summaryH, { r: 12, fill: AT.white, stroke: AT.line })
  let fy = y - 10
  fieldRows.forEach((row, ri) => {
    row.forEach(([label, value], ci) => {
      const x = left + 14 + ci * (colW + 16)
      text(label.toUpperCase(), x, fy - 2, 6.8, bold, AT.muted, { characterSpacing: 0.5 })
      wrap(value, sans, 9.2, colW).forEach((line, li) => text(line, x, fy - 12 - li * 11.5, 9.2, ci === 0 && ri === 0 ? bold : sans, AT.ink))
    })
    fy -= rowHeights[ri]
    if (ri < fieldRows.length - 1) page.drawLine({ start: { x: left + 14, y: fy + 3 }, end: { x: right - 14, y: fy + 3 }, thickness: 0.5, color: AT.line })
  })
  y -= summaryH + 16

  // ---------- Integrity ----------
  const hashes = [
    ['Original document SHA-256', original.Sha256],
    ['Signed document SHA-256', signed?.Sha256],
  ].filter(([, v]) => available(v))
  if (hashes.length) {
    const hashH = 40 + hashes.length * 24
    ensure(hashH + 30)
    box(left, y, width, hashH, { r: 12, fill: AT.blueSoft, stroke: AT.blueLine })
    // shield mark
    page.drawSvgPath('M8 0 L16 3 V8 C16 13 12.5 16.5 8 18 C3.5 16.5 0 13 0 8 V3 Z', { x: left + 14, y: y - 12, color: AT.blue })
    page.drawSvgPath('M4.5 9 L7 11.5 L11.8 6.5', { x: left + 14, y: y - 12, borderColor: AT.white, borderWidth: 1.6 })
    text('Document integrity', left + 38, y - 12, 9.5, bold, AT.blueDark)
    text('Any change to the document changes these fingerprints.', left + 38, y - 24, 7.5, sans, AT.muted)
    hashes.forEach(([label, value], i) => {
      const hy = y - 42 - i * 24
      text(label, left + 38, hy, 7, bold, AT.text)
      text(value, left + 38, hy - 10, 7.6, mono, AT.ink, { maxWidth: width - 52 })
    })
    y -= hashH + 22
  }

  // ---------- About ----------
  const about =
    'This certificate records the electronic signing of the document above: who took part, how each identity was verified, the evidence captured (face scan, fingerprint match, live photo, location) and the time of every step. The SHA-256 fingerprints let anyone confirm the document has not changed since it was signed.'
  const aboutLines = wrap(about, sans, 7.8, width - 28)
  const aboutH = aboutLines.length * 10 + 30
  ensure(aboutH)
  box(left, y, width, aboutH, { r: 10, fill: AT.panel, stroke: AT.line })
  text('About this audit trail', left + 14, y - 11, 8.6, bold, AT.ink)
  aboutLines.forEach((l, i) => text(l, left + 14, y - 25 - i * 10, 7.8, sans, AT.muted))
  y -= aboutH + 22

  // ---------- Participants ----------
  const participants = signers.map((s, index) => ({ ...s, serial: index + 1, role: s.Kind === 'reviewer' ? 'Reviewer' : 'Signer' }))
  if (c.SenderName || c.SenderEmail) {
    const existing = participants.find((s) => s.Email?.toLowerCase() === c.SenderEmail?.toLowerCase())
    if (existing) existing.role += ' / Sender'
    else participants.push({ serial: participants.length + 1, Name: c.SenderName, Email: c.SenderEmail, Kind: 'sender', role: 'Sender' })
  }

  // Signatures are PNG; face scans and live photos are JPEG
  const embedFromDataUrl = async (value, what, who) => {
    const m = /^data:image\/(png|jpe?g);base64,([A-Za-z0-9+/=]+)$/.exec(String(value || ''))
    if (!m) return null
    const bytes = Buffer.from(m[2], 'base64')
    try {
      return await embedImage(pdf, new Uint8Array(bytes))
    } catch (err) {
      console.warn(`[signing] ${what} could not be embedded for contract ${contractId}, participant ${who}: ${err.message}`)
      return null
    }
  }

  const statusOf = (p) =>
    p.Kind === 'sender' ? null : p.DeclinedAt ? (p.Kind === 'reviewer' ? 'Rejected' : 'Declined') : p.Signed ? (p.Kind === 'reviewer' ? 'Approved' : 'Signed') : 'Pending'
  const statusColors = {
    Signed: [AT.green, AT.greenSoft],
    Approved: [AT.green, AT.greenSoft],
    Pending: [AT.amber, AT.amberSoft],
    Declined: [AT.red, AT.redSoft],
    Rejected: [AT.red, AT.redSoft],
  }
  const sigType = (p) => (p.SignatureType === 'stamp' ? 'Generated by method' : p.SignatureType === 'type' ? 'Typed' : p.SignatureType === 'draw' ? 'Drawn' : null)

  let participantsHeading = false

  const headerH = 46
  const pad = 12
  const timeW = 132
  const proofW = 150
  const detailW = width - timeW - proofW
  const zones = { time: left, details: left + timeW, proof: right - proofW }

  for (const p of participants) {
    const evidence = parseJson(p.VerificationJson) || {}
    const location = parseJson(p.LocationJson)
    const methodId = p.SignedMethod ?? (p.Kind === 'sender' ? null : p.Method)
    const methodLabel = methodId ? (METHOD_LABELS[methodId] ?? methodId) : null
    const coords =
      location && available(location.lat) && available(location.lng)
        ? `${location.lat}, ${location.lng}${location.accuracy != null ? ` (within ${location.accuracy} m)` : ''}`
        : null

    // Timeline
    const steps = [
      ['Invited', p.InvitedAt, AT.blue],
      ['Viewed', p.ViewedAt, AT.blueMid],
      [p.Kind === 'reviewer' ? 'Approved' : 'Signed', p.SignedAt, AT.greenDot],
      [p.Kind === 'reviewer' ? 'Rejected' : 'Declined', p.DeclinedAt, AT.red],
    ].filter(([, v]) => available(v))
    const timeH = steps.length ? steps.length * 34 - 6 : 0

    // Details (label / value)
    const kvLabelW = 74
    const details = [
      ['Verification', p.Verification],
      ['Aadhaar', evidence.aadhaar],
      ['IP address', p.SignedIp],
      ['Browser / OS', auditBrowser(p.SignedUserAgent)],
      ['Signature', sigType(p)],
      ['Location', coords],
      ['Address', p.LocationAddress],
      ['Comment', p.ReviewComment],
      ['Decline reason', p.DeclineReason],
      ['Certificate', evidence.certificate?.subject],
      ['Issuer', evidence.certificate?.issuer],
      ['Serial', evidence.certificate?.serial],
      ['Valid until', evidence.certificate?.validTo],
    ]
      .filter(([, v]) => available(v))
      .map(([label, value]) => {
        const lines = wrap(value, sans, 8.2, detailW - pad * 2 - kvLabelW)
        return { label, lines, h: lines.length * 10.4 + 6 }
      })
    const detailsH = details.reduce((a, d) => a + d.h, 0)

    // Method & proof column
    const innerProof = proofW - pad * 2
    const proof = []
    if (methodLabel) {
      const lines = wrap(methodLabel, bold, 8.6, innerProof)
      proof.push({ h: 16 + lines.length * 10.5 + 6, draw: (x, top) => {
        text('METHOD & PROOF', x, top, 6.6, bold, AT.muted, { characterSpacing: 0.6 })
        lines.forEach((l, i) => text(l, x, top - 12 - i * 10.5, 8.6, bold, AT.blueDark))
      } })
    }
    if (methodId === 'AADHAAR_FACE') {
      const face = await embedFromDataUrl(evidence.photo, 'face scan', p.serial)
      if (face) {
        const s = fit(face, innerProof - 10, 96)
        proof.push({ h: s.height + 10 + 22, draw: (x, top) => {
          box(x, top, s.width + 10, s.height + 10, { r: 8, fill: AT.white, stroke: AT.blueLine, strokeWidth: 1 })
          page.drawImage(face, { x: x + 5, y: top - 5 - s.height, width: s.width, height: s.height })
          // corner scan brackets
          const bx = x + 2, by = top - 2, bw = s.width + 6, bh = s.height + 6, k = 9
          ;[[bx, by, 1, -1], [bx + bw, by, -1, -1], [bx, by - bh, 1, 1], [bx + bw, by - bh, -1, 1]].forEach(([cx, cy, dx, dy]) => {
            page.drawLine({ start: { x: cx, y: cy }, end: { x: cx + dx * k, y: cy }, thickness: 1.6, color: AT.blue })
            page.drawLine({ start: { x: cx, y: cy }, end: { x: cx, y: cy + dy * k }, thickness: 1.6, color: AT.blue })
          })
          pill('Face matched', x, top - s.height - 16, AT.green, AT.greenSoft, { size: 6.5 })
        } })
      } else {
        proof.push({ h: 22, draw: (x, top) => pill('Face authenticated', x, top, AT.green, AT.greenSoft, { size: 6.5 }) })
      }
    } else if (methodId === 'AADHAAR_FINGERPRINT') {
      const meta = [evidence.quality != null ? `Scan quality ${evidence.quality}/100` : null, evidence.reference ? `Ref. ${evidence.reference}` : null].filter(Boolean)
      const metaLines = meta.flatMap((m) => wrap(m, sans, 7.2, innerProof))
      proof.push({ h: 58 + metaLines.length * 9 + 8, draw: (x, top) => {
        page.drawCircle({ x: x + 26, y: top - 26, size: 26, color: AT.blueSoft, borderColor: AT.blueLine, borderWidth: 1 })
        const scale = 1.75
        FINGERPRINT_PATHS.forEach((d) => page.drawSvgPath(d, { x: x + 26 - 12 * scale, y: top - 26 + 12 * scale, scale, borderColor: AT.blue, borderWidth: 1.3, borderLineCap: 1 }))
        pill('Matched', x + 60, top - 12, AT.green, AT.greenSoft, { size: 6.5 })
        metaLines.forEach((l, i) => text(l, x, top - 60 - i * 9, 7.2, sans, AT.muted))
      } })
    } else if (methodId === 'AADHAAR_OTP' || methodId === 'SMART_ESIGN') {
      proof.push({ h: 22, draw: (x, top) => pill('OTP verified', x, top, AT.green, AT.greenSoft, { size: 6.5 }) })
    } else if (methodId === 'DSC_TOKEN') {
      proof.push({ h: 22, draw: (x, top) => pill('Certificate signed', x, top, AT.green, AT.greenSoft, { size: 6.5 }) })
    } else if (methodId === 'CLICKWRAP' && evidence.acceptedName) {
      const lines = wrap(`Accepted as "${evidence.acceptedName}"`, sans, 7.6, innerProof)
      proof.push({ h: 22 + lines.length * 9.5, draw: (x, top) => {
        pill('Accepted', x, top, AT.green, AT.greenSoft, { size: 6.5 })
        lines.forEach((l, i) => text(l, x, top - 18 - i * 9.5, 7.6, sans, AT.muted))
      } })
    }
    const livePhoto = p.PhotoImage ? await embedFromDataUrl(p.PhotoImage, 'live photo', p.serial) : null
    if (livePhoto) {
      const s = fit(livePhoto, Math.min(innerProof - 10, 96), 64)
      proof.push({ h: 12 + s.height + 10 + 8, draw: (x, top) => {
        text('LIVE PHOTO', x, top, 6.6, bold, AT.muted, { characterSpacing: 0.6 })
        box(x, top - 11, s.width + 10, s.height + 10, { r: 7, fill: AT.white, stroke: AT.line })
        page.drawImage(livePhoto, { x: x + 5, y: top - 16 - s.height, width: s.width, height: s.height })
      } })
    }
    const signature = p.SignatureImage ? await embedFromDataUrl(p.SignatureImage, 'signature', p.serial) : null
    if (signature) {
      const s = fit(signature, innerProof - 10, 44)
      proof.push({ h: 12 + s.height + 10 + 4, draw: (x, top) => {
        text('SIGNATURE', x, top, 6.6, bold, AT.muted, { characterSpacing: 0.6 })
        box(x, top - 11, innerProof, s.height + 10, { r: 7, fill: AT.white, stroke: AT.line })
        page.drawImage(signature, { x: x + (innerProof - s.width) / 2, y: top - 16 - s.height, width: s.width, height: s.height })
      } })
    }
    const proofH = proof.reduce((a, item) => a + item.h, 0)

    const bodyH = Math.max(timeH, detailsH, proofH, 30) + pad * 2
    const cardH = headerH + bodyH
    if (!participantsHeading) {
      section('Participants', 'Who took part, how each identity was verified, and the evidence captured at signing', cardH + 12)
      participantsHeading = true
    }
    ensure(cardH + 12)
    const top = y

    // Card frame + header
    box(left, top, width, cardH, { r: 12, fill: AT.white, stroke: AT.line })
    box(left, top, width, headerH, { r: 12, fill: AT.panel })
    page.drawRectangle({ x: left + 0.6, y: top - headerH, width: width - 1.2, height: 12, color: AT.panel })
    page.drawLine({ start: { x: left, y: top - headerH }, end: { x: right, y: top - headerH }, thickness: 0.6, color: AT.line })
    page.drawCircle({ x: left + 26, y: top - headerH / 2, size: 14, color: p.Kind === 'sender' ? AT.blueDark : AT.blue })
    const ini = initials(p.Name)
    page.drawText(ini, { x: left + 26 - bold.widthOfTextAtSize(ini, 9) / 2, y: top - headerH / 2 - 3.2, size: 9, font: bold, color: AT.white })
    let chipRight = right - 12
    const st = statusOf(p)
    if (st) chipRight -= pill(st, chipRight, top - 15, ...(statusColors[st] ?? [AT.text, AT.panel]), { align: 'right' }) + 6
    chipRight -= pill(p.role, chipRight, top - 15, AT.blue, AT.white, { align: 'right', border: AT.blueLine }) + 6
    text(p.Name || 'Participant', left + 48, top - 12, 10.5, bold, AT.ink, { maxWidth: chipRight - left - 56 })
    const contact = [p.Email, p.Phone].filter(available).join('   |   ')
    if (contact) text(contact, left + 48, top - 27, 7.8, sans, AT.muted, { maxWidth: chipRight - left - 56 })

    // Column dividers
    const bodyTop = top - headerH
    ;[zones.details, zones.proof].forEach((x) =>
      page.drawLine({ start: { x, y: bodyTop - 8 }, end: { x, y: top - cardH + 8 }, thickness: 0.5, color: AT.line }),
    )

    // Timeline
    let ty = bodyTop - pad
    steps.forEach(([label, when, color], i) => {
      const cx = zones.time + pad + 5
      if (i < steps.length - 1) page.drawLine({ start: { x: cx, y: ty - 6 }, end: { x: cx, y: ty - 34 }, thickness: 1, color: AT.line })
      page.drawCircle({ x: cx, y: ty - 5, size: 4.2, color, borderColor: AT.white, borderWidth: 1.4 })
      text(label, cx + 10, ty, 8.2, bold, AT.ink)
      text(fullTimestamp(when), cx + 10, ty - 11, 7, sans, AT.muted, { maxWidth: timeW - pad * 2 - 14 })
      ty -= 34
    })
    if (!steps.length) text(p.Kind === 'sender' ? 'Sent the contract' : 'No activity yet', zones.time + pad, ty, 7.8, sans, AT.muted)

    // Details
    let dy = bodyTop - pad
    for (const d of details) {
      text(d.label, zones.details + pad, dy, 7.4, bold, AT.muted)
      d.lines.forEach((l, i) => text(l, zones.details + pad + kvLabelW, dy - i * 10.4, 8.2, sans, AT.ink))
      dy -= d.h
    }
    if (!details.length) text('-', zones.details + pad, dy, 8, sans, AT.muted)

    // Proof
    let py = bodyTop - pad
    for (const item of proof) {
      item.draw(zones.proof + pad, py)
      py -= item.h
    }

    y = top - cardH - 12
  }

  // ---------- Activity history ----------
  if (events.length) {
    y -= 6
    section('Activity history', 'Every recorded step, oldest first', 22 + 48)
    const nameByOrder = new Map(signers.map((s) => [s.SignerOrder, s.Name]))
    const cols = [
      { key: 'time', label: 'Date & time (UTC)', w: 104 },
      { key: 'event', label: 'Event', w: 82 },
      { key: 'who', label: 'Participant', w: 92 },
      { key: 'detail', label: 'Details', w: width - 104 - 82 - 92 - 76 },
      { key: 'ip', label: 'IP address', w: 76 },
    ]
    const drawHead = () => {
      box(left, y, width, 22, { r: 7, fill: AT.blueDark })
      let x = left
      cols.forEach((col) => {
        text(col.label.toUpperCase(), x + 8, y - 8, 6.6, bold, AT.white, { characterSpacing: 0.4 })
        x += col.w
      })
      y -= 22
    }
    drawHead()
    events.forEach((e, i) => {
      const cells = {
        time: fullTimestamp(e.CreatedAt)?.replace(' UTC', '') ?? '-',
        event: EVENT_LABELS[e.Event] ?? e.Event,
        who: e.SignerOrder != null ? nameByOrder.get(e.SignerOrder) ?? '-' : 'System',
        detail: e.Detail || '-',
        ip: e.IpAddress || '-',
      }
      const wrapped = cols.map((col) => wrap(cells[col.key], col.key === 'event' ? bold : sans, 7.6, col.w - 14))
      const rowH = Math.max(...wrapped.map((l) => l.length)) * 9.6 + 10
      if (y - rowH < bottom) {
        newPage()
        drawHead()
      }
      if (i % 2 === 1) page.drawRectangle({ x: left, y: y - rowH, width, height: rowH, color: AT.panel })
      let x = left
      cols.forEach((col, ci) => {
        wrapped[ci].forEach((line, li) => text(line, x + 8, y - 6 - li * 9.6, 7.6, col.key === 'event' ? bold : sans, col.key === 'event' ? AT.blueDark : AT.text))
        x += col.w
      })
      y -= rowH
      page.drawLine({ start: { x: left, y }, end: { x: right, y }, thickness: 0.4, color: AT.line })
    })
    y -= 14
  }

  // ---------- Footer on every page ----------
  pages.forEach((pg, index) => {
    pg.drawLine({ start: { x: left, y: 44 }, end: { x: right, y: 44 }, thickness: 0.6, color: AT.line })
    pg.drawRectangle({ x: left, y: 26, width: 7, height: 7, color: AT.blue })
    const footer = `${config.auditTrail.subtitle || c.OrgName || 'Esign Builder'}  |  Digitally generated audit trail  |  Document ${safe(c.Id)}`
    pg.drawText(safe(footer), { x: left + 12, y: 27, size: 7, font: sans, color: AT.muted, maxWidth: 420 })
    const num = `Page ${index + 1} of ${pages.length}`
    pg.drawText(num, { x: right - bold.widthOfTextAtSize(num, 7), y: 27, size: 7, font: bold, color: AT.text })
  })
  return Buffer.from(await pdf.save())
}
const cleanFileName = (name) => String(name).replace(/[\\/:*?"<>|]+/g, ' ').trim().slice(0, 150) || 'contract'
const signedFileName = (name) => `${cleanFileName(name)} - signed.pdf`
const auditFileName = (name) => `${cleanFileName(name)} - audit trail.pdf`
const PDF_STATUS_FIELDS = {
  signed: { status: 'SignedPdfStatus', startedAt: 'SignedPdfStartedAt', generatedAt: 'SignedPdfGeneratedAt', error: 'SignedPdfError' },
  audit: { status: 'AuditPdfStatus', startedAt: 'AuditPdfStartedAt', generatedAt: 'AuditPdfGeneratedAt', error: 'AuditPdfError' },
}

async function setPdfStatus(contractId, kind, status, error = null, generated = false) {
  const fields = PDF_STATUS_FIELDS[kind]
  await query(
    `UPDATE ${t.Contracts}
     SET ${fields.status} = @status,
         ${fields.startedAt} = CASE WHEN @status = N'generating' THEN SYSUTCDATETIME() ELSE NULL END,
         ${fields.generatedAt} = CASE WHEN @status = N'ready' AND (@generated = 1 OR ${fields.generatedAt} IS NULL) THEN SYSUTCDATETIME() ELSE ${fields.generatedAt} END,
         ${fields.error} = @error
     WHERE Id = @contractId`,
    { contractId, status, error: error ? String(error).slice(0, 1000) : null, generated },
  )
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
// A generation that has not finished within this many minutes is treated as abandoned (crash/restart) and may be reclaimed
const PDF_STALE_MINUTES = 3
// Callers that find another request generating the same PDF wait up to 90 s (180 x 500 ms) for it
const PDF_WAIT_ATTEMPTS = 180

async function ensurePdfDocument(contractId, kind) {
  const [existing] = await query(
    `SELECT FileName, Data, SizeBytes, Sha256 FROM ${t.ContractDocuments} WHERE ContractId = @contractId AND Kind = @kind`,
    { contractId, kind },
  )
  if (existing) {
    const data = Buffer.from(existing.Data)
    if (!data.length || existing.SizeBytes !== data.length || existing.Sha256 !== sha256(data)) {
      const error = `Stored ${kind} PDF failed its integrity check`
      await setPdfStatus(contractId, kind, 'failed', error)
      if (kind === 'signed') throw new Error(error)
    } else {
      await setPdfStatus(contractId, kind, 'ready')
      return { fileName: existing.FileName, data }
    }
  }

  const fields = PDF_STATUS_FIELDS[kind]
  const claimGeneration = async () => {
    const claimed = await query(
      `UPDATE ${t.Contracts}
       SET ${fields.status} = N'generating', ${fields.startedAt} = SYSUTCDATETIME(), ${fields.error} = NULL
       OUTPUT inserted.Id
       WHERE Id = @contractId AND (
         ${fields.status} IN (N'pending', N'failed', N'ready')
         OR (${fields.status} = N'generating' AND (${fields.startedAt} IS NULL OR ${fields.startedAt} < DATEADD(minute, -${PDF_STALE_MINUTES}, SYSUTCDATETIME())))
       )`,
      { contractId },
    )
    return claimed.length > 0
  }
  let claimed = await claimGeneration()
  for (let attempt = 0; !claimed && attempt < PDF_WAIT_ATTEMPTS; attempt += 1) {
    await sleep(500)
    const [saved] = await query(
      `SELECT FileName, Data, SizeBytes, Sha256 FROM ${t.ContractDocuments} WHERE ContractId = @contractId AND Kind = @kind`,
      { contractId, kind },
    )
    if (saved) {
      const data = Buffer.from(saved.Data)
      if (data.length && saved.SizeBytes === data.length && saved.Sha256 === sha256(data)) {
        await setPdfStatus(contractId, kind, 'ready')
        return { fileName: saved.FileName, data }
      }
    }
    claimed = await claimGeneration()
  }
  if (!claimed) throw new Error(`${kind} PDF generation is already in progress`)

  try {
    const [c] = await query(`SELECT Name FROM ${t.Contracts} WHERE Id = @contractId`, { contractId })
    if (!c) throw new Error('Contract not found')
    const data = kind === 'signed' ? await buildSignedPdf(contractId) : await buildAuditTrailPdf(contractId)
    const fileName = kind === 'signed' ? signedFileName(c.Name) : auditFileName(c.Name)
    if (kind === 'audit') {
      await query(
        `MERGE ${t.ContractDocuments} WITH (HOLDLOCK) AS target
         USING (SELECT @contractId AS ContractId, @kind AS Kind) AS source
         ON target.ContractId = source.ContractId AND target.Kind = source.Kind
         WHEN MATCHED THEN UPDATE SET FileName = @fileName, SizeBytes = @size, Sha256 = @hash, Data = @data, CreatedAt = SYSUTCDATETIME()
         WHEN NOT MATCHED THEN INSERT (ContractId, Kind, FileName, SizeBytes, Sha256, Data)
           VALUES (@contractId, @kind, @fileName, @size, @hash, @data);`,
        { contractId, kind, fileName, size: data.length, hash: sha256(data), data: binary(data) },
      )
    } else {
      await query(
        `IF NOT EXISTS (SELECT 1 FROM ${t.ContractDocuments} WHERE ContractId = @contractId AND Kind = @kind)
           INSERT INTO ${t.ContractDocuments} (ContractId, Kind, FileName, SizeBytes, Sha256, Data)
           VALUES (@contractId, @kind, @fileName, @size, @hash, @data)`,
        { contractId, kind, fileName, size: data.length, hash: sha256(data), data: binary(data) },
      )
    }
    const [saved] = await query(
      `SELECT FileName, Data FROM ${t.ContractDocuments} WHERE ContractId = @contractId AND Kind = @kind`,
      { contractId, kind },
    )
    if (!saved) throw new Error(`Could not save ${kind} PDF`)
    await setPdfStatus(contractId, kind, 'ready', null, true)
    return { fileName: saved.FileName, data: Buffer.from(saved.Data) }
  } catch (err) {
    await setPdfStatus(contractId, kind, 'failed', err.message)
    throw err
  }
}

// Returns the stored signed PDF, building and saving it first if needed.
export async function ensureSignedDocument(contractId) {
  return ensurePdfDocument(contractId, 'signed')
}

export async function ensureAuditTrailDocument(contractId) {
  return ensurePdfDocument(contractId, 'audit')
}

async function recordCompletionEvent(contractId, req) {
  await transaction(async (run) => {
    await run(`SELECT Id FROM ${t.Contracts} WITH (UPDLOCK, HOLDLOCK) WHERE Id = @contractId`, { contractId })
    const [existing] = await run(
      `SELECT TOP 1 Id FROM ${t.ContractEvents} WHERE ContractId = @contractId AND Event = N'completed'`,
      { contractId },
    )
    if (!existing) await logEvent(run, { contractId, event: 'completed', detail: 'All required participants completed signing', req })
  })
}

const SMTP_RETRY_DELAYS_MS = [2000, 5000, 15000]
const TRANSIENT_SMTP_CODES = new Set(['ECONNECTION', 'ETIMEDOUT', 'ESOCKET', 'ECONNRESET', 'EDNS', 'ECONNREFUSED'])
// 4xx SMTP replies are temporary by definition (421 too many connections, 450/451/452, 454 ...)
const isTransientSmtpError = (err) =>
  (err?.responseCode >= 400 && err.responseCode < 500) || TRANSIENT_SMTP_CODES.has(err?.code)

async function deliverCompletionEmail(contractId, signer, kind, document, contractName) {
  const claimed = await query(
    `UPDATE ${t.ContractEmailDeliveries}
     SET Status = N'sending', AttemptCount = AttemptCount + 1, LastAttemptAt = SYSUTCDATETIME(), LastError = NULL
     OUTPUT inserted.Status
     WHERE ContractId = @contractId AND SignerOrder = @order AND Kind = @kind
       AND (Status IN (N'pending', N'failed')
         OR (Status = N'sending' AND LastAttemptAt < DATEADD(minute, -5, SYSUTCDATETIME())))`,
    { contractId, order: signer.SignerOrder, kind },
  )
  if (!claimed.length) return

  try {
    const sendOnce = () => kind === 'signed'
      ? sendSigningCompleted({ to: signer.Email, name: signer.Name, contractName, fileName: document.fileName, pdf: document.data })
      : sendAuditTrailEmail({ to: signer.Email, name: signer.Name, contractName, fileName: document.fileName, pdf: document.data })
    // Temporary SMTP refusals (throttling, dropped connections) are retried a few times before giving up
    let sent
    for (let attempt = 0; ; attempt += 1) {
      try {
        sent = await sendOnce()
        break
      } catch (err) {
        if (attempt >= SMTP_RETRY_DELAYS_MS.length || !isTransientSmtpError(err)) throw err
        console.warn(`[signing] ${kind} email to signer ${signer.SignerOrder} of contract ${contractId} hit a temporary SMTP error (${err.responseCode || err.code || err.message}); retrying`)
        await sleep(SMTP_RETRY_DELAYS_MS[attempt])
      }
    }
    if (!sent) throw new Error('SMTP is not configured; email was not delivered')
    await query(
      `UPDATE ${t.ContractEmailDeliveries}
       SET Status = N'sent', SentAt = SYSUTCDATETIME(), LastError = NULL
       WHERE ContractId = @contractId AND SignerOrder = @order AND Kind = @kind AND Status = N'sending'`,
      { contractId, order: signer.SignerOrder, kind },
    )
  }catch (err) {
  // Detailed SMTP error logging for production debugging
  console.error(`[signing] ${kind} completion email SMTP error`, {
    contractId,
    signerOrder: signer.SignerOrder,
    recipient: JSON.stringify(signer.Email),
    kind,
    code: err.code,
    responseCode: err.responseCode,
    response: err.response,
    command: err.command,
    message: err.message,
    rejected: err.rejected,
    rejectedErrors: err.rejectedErrors,
  });

  const error = [err.code, err.responseCode].filter(Boolean).join(' / ');
  const summary = error
    ? `Mail delivery failed (${error})`
    : 'Mail delivery failed';

  await query(
    `UPDATE ${t.ContractEmailDeliveries}
     SET Status = N'failed', LastError = @error
     WHERE ContractId = @contractId
       AND SignerOrder = @order
       AND Kind = @kind
       AND Status = N'sending'`,
    {
      contractId,
      order: signer.SignerOrder,
      kind,
      error: summary,
    },
  );

  console.error(
    `[signing] ${kind} completion email failed for contract ${contractId}: ${summary}`
  );
}
}

// Completes document generation and both independent email deliveries; failed emails can be retried.
export async function finalizeContract(contractId, req) {
  const [contract] = await query(
    `SELECT Id, Name, Status FROM ${t.Contracts} WHERE Id = @contractId`,
    { contractId },
  )
  if (!contract || contract.Status !== 'completed') throw new Error('Contract is not eligible for finalization')
  const [eligibility] = await query(
    `SELECT
       SUM(CASE WHEN Signed = 0 THEN 1 ELSE 0 END) AS PendingCount,
       SUM(CASE WHEN Kind = N'signer' THEN 1 ELSE 0 END) AS SignerCount
     FROM ${t.ContractSigners} WHERE ContractId = @contractId`,
    { contractId },
  )
  if (!eligibility.SignerCount || eligibility.PendingCount) throw new Error('Contract has participants who have not completed signing')

  await recordCompletionEvent(contractId, req)
  let signed = null
  let audit = null
  try {
    signed = await ensureSignedDocument(contractId)
  } catch (err) {
    console.error(`[signing] signed PDF generation failed for contract ${contractId}: ${err.message}`)
  }
  try {
    audit = await ensureAuditTrailDocument(contractId)
  } catch (err) {
    console.error(`[signing] audit PDF generation failed for contract ${contractId}: ${err.message}`)
  }

  const signers = await query(
    `SELECT SignerOrder, Name, Email FROM ${t.ContractSigners}
     WHERE ContractId = @contractId AND Kind = N'signer' ORDER BY SignerOrder`,
    { contractId },
  )
  for (const kind of ['signed', 'audit']) {
    await query(
      `MERGE ${t.ContractEmailDeliveries} WITH (HOLDLOCK) AS target
       USING (
         SELECT s.ContractId, s.SignerOrder
         FROM ${t.ContractSigners} s
         WHERE s.ContractId = @contractId AND s.Kind = N'signer'
       ) AS source
       ON target.ContractId = source.ContractId AND target.SignerOrder = source.SignerOrder AND target.Kind = @kind
       WHEN NOT MATCHED THEN
         INSERT (ContractId, SignerOrder, Kind, Status)
         VALUES (source.ContractId, source.SignerOrder, @kind, N'pending');`,
      { contractId, kind },
    )
    const document = kind === 'signed' ? signed : audit
    if (!document) continue
    for (const signer of signers) await deliverCompletionEmail(contractId, signer, kind, document, contract.Name)
  }
  return query(
    `SELECT SignerOrder AS signerOrder, Kind AS kind, Status AS status, AttemptCount AS attempts, SentAt AS sentAt, LastError AS error
     FROM ${t.ContractEmailDeliveries} WHERE ContractId = @contractId ORDER BY SignerOrder, Kind`,
    { contractId },
  )
}

// Delays before finalize is tried again when a PDF could not be built or an email was not delivered
const FINALIZE_RETRY_DELAYS_MS = [60_000, 5 * 60_000, 15 * 60_000]

/*
 * Runs finalizeContract without holding up the caller's HTTP response, and tries again later
 * while a PDF is missing or any completion email is still pending/failed. Every step of
 * finalizeContract is idempotent (stored PDFs are reused, sent emails are never re-sent).
 */
export function finalizeInBackground(contractId, req, attempt = 0) {
  const retry = (reason) => {
    if (attempt >= FINALIZE_RETRY_DELAYS_MS.length) {
      console.error(`[signing] giving up automatic finalize for contract ${contractId} after ${attempt + 1} attempts: ${reason}`)
      return
    }
    const delay = FINALIZE_RETRY_DELAYS_MS[attempt]
    console.warn(`[signing] finalize for contract ${contractId} incomplete (${reason}); retrying in ${Math.round(delay / 1000)} s`)
    setTimeout(() => finalizeInBackground(contractId, req, attempt + 1), delay).unref?.()
  }
  finalizeContract(contractId, req)
    .then((deliveries) => {
      const open = deliveries.filter((d) => d.status !== 'sent')
      if (open.length) retry(open.map((d) => `${d.kind}#${d.signerOrder}:${d.status}`).join(', '))
    })
    .catch((err) => {
      console.error('[signing] could not finalise contract', contractId, err)
      retry(err.message)
    })
}
