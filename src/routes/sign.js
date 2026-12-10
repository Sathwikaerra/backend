import { Router } from 'express'
import { query, text, transaction, t } from '../db.js'
import { sendSigningDeclined } from '../mailer.js'
import { METHOD_LABELS, STATUS_SQL, buildSignedPdf, ensureSignedDocument, finalizeInBackground, hashToken, inviteNext, logEvent } from '../signing.js'
import { HttpError, badRequest, handle, notFound, parseJson } from '../utils.js'
import { reverseGeocode } from '../geocode.js'
import { allowedMethods, completeVerification, mayViewDocument, sandbox, startVerification, useVerification } from '../verification.js'

/*
 * Public signing API. No login: the link token in the URL identifies the signer.
 *   GET  /api/sign/:token            -> what this signer sees (document info, their boxes, progress)
 *   GET  /api/sign/:token/document   -> the PDF (the signed one once everyone has signed); signers who still have to
 *                                       sign pass ?challengeId= of their verified identity check
 *   POST /api/sign/:token/verify/start     -> { method, aadhaar?, consent? } begins the identity check for a signing method
 *   POST /api/sign/:token/verify/complete  -> { challengeId, code? | capture? | certificateId + pin } finishes it
 *   POST /api/sign/:token/address    -> { lat, lng } the address of a location, to show the signer before they sign
 *   POST /api/sign/:token/sign       -> { signature, type, consent, method, challengeId?, acceptedName? } signs
 *   POST /api/sign/:token/approve    -> { comment? } a reviewer approves; signers are invited once all reviewers have
 *   POST /api/sign/:token/decline    -> { reason } declines (a reviewer: rejects) and stops the contract
 */
const router = Router()
const MAX_SIGNATURE_CHARS = 700_000

async function findSigner(token) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) throw notFound('Signing link')
  const [row] = await query(
    `SELECT s.ContractId, s.SignerOrder, s.RoleId, s.Kind, s.Name, s.Email, s.Phone, s.Method, s.Methods, s.SignedMethod, s.Verification, s.Captures, s.Signed, s.SignedAt, s.DeclinedAt, s.ViewedAt,
            c.Name AS ContractName, c.SigningMethod, c.ExpiresAt, c.CompletedAt, c.BoxesJson, c.ParticipantsJson, c.CreatedBy,
            ${STATUS_SQL} AS Status, o.Name AS OrgName, u.Name AS SenderName, u.Email AS SenderEmail
     FROM ${t.ContractSigners} s
     JOIN ${t.Contracts} c ON c.Id = s.ContractId
     JOIN ${t.Organisations} o ON o.Id = c.OrganisationId
     LEFT JOIN ${t.Users} u ON u.Id = c.CreatedBy
     WHERE s.TokenHash = @hash`,
    { hash: hashToken(token) },
  )
  // Same answer for a wrong, replaced or deleted link
  if (!row) throw new HttpError(404, 'This signing link is not valid. It may have been replaced by a newer invitation.')
  return row
}

const signerStatus = (s) => (s.Signed ? 'signed' : s.DeclinedAt ? 'declined' : 'pending')

// The signer's view of the contract
async function signingView(me) {
  const signers = await query(
    `SELECT SignerOrder, RoleId, Kind, Name, Signed, SignedAt, DeclinedAt, SignatureImage FROM ${t.ContractSigners} WHERE ContractId = @id ORDER BY SignerOrder`,
    { id: me.ContractId },
  )
  const participants = parseJson(me.ParticipantsJson, [])
  const byRole = new Map(signers.map((s) => [s.RoleId, s]))
  const earlierUnsigned = signers.filter((s) => s.SignerOrder < me.SignerOrder && !s.Signed)
  const pendingReviewers = signers.filter((s) => s.Kind === 'reviewer' && !s.Signed)
  const names = (list) => list.map((s) => s.Name).join(', ')
  const reviewer = me.Kind === 'reviewer'

  let blockedReason = null
  if (me.Status === 'expired') blockedReason = `This contract has expired and can no longer be ${reviewer ? 'reviewed' : 'signed'}.`
  else if (me.Status === 'cancelled') blockedReason = 'The sender has cancelled this contract.'
  else if (me.Status === 'declined' && !me.DeclinedAt) blockedReason = 'Another participant declined or rejected this contract, so it has been stopped.'
  else if (!reviewer && pendingReviewers.length) {
    // Signers always wait for every reviewer, whatever the signing order
    blockedReason = `This document is being reviewed by ${names(pendingReviewers)}. We'll email you when it's ready for your signature.`
  } else if (me.SigningMethod !== 'parallel' && earlierUnsigned.length) {
    blockedReason = `Waiting for ${names(earlierUnsigned)} to ${reviewer ? 'review' : 'sign'} first. We'll email you when it's your turn.`
  }

  const boxes = parseJson(me.BoxesJson, []).map((b) => {
    const owner = byRole.get(b.owner)
    const kind = participants.find((p) => p.id === b.owner)?.kind
    return {
      id: b.id,
      page: b.page,
      x: b.x,
      y: b.y,
      w: b.w,
      h: b.h,
      mine: b.owner === me.RoleId,
      kind: owner ? 'signer' : kind === 'auto' ? 'auto' : 'other',
      signerOrder: owner?.SignerOrder ?? null,
      label: owner ? owner.Name : kind === 'auto' ? me.OrgName : 'Participant',
      signed: !!owner?.Signed,
    }
  })

  return {
    contract: {
      id: me.ContractId,
      name: me.ContractName,
      organisation: me.OrgName,
      sender: me.SenderName,
      status: me.Status,
      signingMethod: me.SigningMethod,
      expiresAt: me.ExpiresAt,
      completedAt: me.CompletedAt,
    },
    // kind 'reviewer': canSign means the reviewer may approve or reject now
    me: {
      order: me.SignerOrder,
      kind: me.Kind,
      name: me.Name,
      email: me.Email,
      status: signerStatus(me),
      signedAt: me.SignedAt,
      // How this signer may sign; each method has its own identity check on the page
      methods: me.Kind === 'reviewer' ? [] : allowedMethods(me),
      signedMethod: me.SignedMethod,
      // Extra evidence the workflow asks for before signing: 'location' (GPS) and/or 'photo' (live camera photo)
      captures: me.Kind === 'reviewer' || !me.Captures ? [] : me.Captures.split(','),
      verification: me.Verification,
    },
    // Aadhaar and DSC checks are imitated (no UIDAI / token connection)
    sandbox,
    canSign: !me.Signed && !me.DeclinedAt && !blockedReason && me.Status === 'incomplete',
    blockedReason: me.Signed || me.DeclinedAt ? null : blockedReason,
    signers: signers.map((s) => ({ order: s.SignerOrder, kind: s.Kind, name: s.Name, status: signerStatus(s), signedAt: s.SignedAt })),
    // Signatures already adopted, shown in their boxes
    signatures: Object.fromEntries(signers.filter((s) => s.Signed && s.SignatureImage).map((s) => [s.SignerOrder, s.SignatureImage])),
    boxes,
    hasSignedDocument: me.Status === 'completed',
  }
}

// GET /api/sign/:token
router.get(
  '/:token',
  handle(async (req, res) => {
    const me = await findSigner(req.params.token)
    if (!me.ViewedAt && me.Status === 'incomplete') {
      const marked = await query(
        `UPDATE ${t.ContractSigners} SET ViewedAt = SYSUTCDATETIME() OUTPUT inserted.Id
         WHERE ContractId = @id AND SignerOrder = @order AND ViewedAt IS NULL`,
        { id: me.ContractId, order: me.SignerOrder },
      )
      if (marked.length) await logEvent(query, { contractId: me.ContractId, signerOrder: me.SignerOrder, event: 'viewed', detail: 'Opened the signing link', req })
    }
    res.json(await signingView(me))
  }),
)

/*
 * GET /api/sign/:token/document[?kind=original|current]
 *   (no kind)  what the page shows: the signed PDF once completed, otherwise the original
 *   original   always the PDF as it was uploaded
 *   current    the document with every signature given so far (built on demand while signing is
 *              still in progress, never stored); the final signed PDF once completed
 */
router.get(
  '/:token/document',
  handle(async (req, res) => {
    const me = await findSigner(req.params.token)
    if (!(await mayViewDocument(me, req.query.challengeId))) throw new HttpError(403, 'Verify your identity to open the document')
    const kind = req.query.kind
    if (kind !== undefined && kind !== 'original' && kind !== 'current') throw badRequest('kind must be original or current')
    const originalFile = async () =>
      (await query(`SELECT FileName, Data FROM ${t.ContractDocuments} WHERE ContractId = @id AND Kind = N'original'`, { id: me.ContractId }))[0]
    let file
    if (kind === 'original') {
      file = await originalFile()
    } else if (kind === 'current' && me.Status !== 'completed') {
      const base = String(me.ContractName || 'contract').replace(/[\\/:*?"<>|]+/g, ' ').trim().slice(0, 150) || 'contract'
      file = { FileName: `${base} - signed so far.pdf`, Data: await buildSignedPdf(me.ContractId, { partial: true }) }
    } else if (me.Status === 'completed') {
      const signed = await ensureSignedDocument(me.ContractId)
      file = { FileName: signed.fileName, Data: signed.data }
    } else {
      file = await originalFile()
    }
    if (!file) throw notFound('Document')
    res.set('Content-Type', 'application/pdf')
    res.set('Cache-Control', 'no-store')
    res.set('Content-Disposition', `${req.query.download ? 'attachment' : 'inline'}; filename*=UTF-8''${encodeURIComponent(file.FileName)}`)
    res.send(file.Data)
  }),
)

const MAX_PHOTO_CHARS = 400_000

const validPoint = (lat, lng) => Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180 && !(lat === 0 && lng === 0)

// Location and live photo the workflow requires from this signer. Returns what to store and a note for the audit trail.
// The address is looked up here, from the coordinates, rather than taken from the page.
async function cleanCaptures(me, body) {
  const wanted = me.Captures ? me.Captures.split(',') : []
  const out = { location: null, address: null, photo: null, note: '' }
  if (wanted.includes('location')) {
    const { lat, lng, accuracy } = body.location ?? {}
    if (!validPoint(lat, lng)) throw badRequest('Share your location to sign this document')
    const acc = Number.isFinite(accuracy) && accuracy >= 0 ? Math.round(accuracy) : null
    out.address = await reverseGeocode(+lat.toFixed(6), +lng.toFixed(6))
    out.location = JSON.stringify({ lat: +lat.toFixed(6), lng: +lng.toFixed(6), accuracy: acc, address: out.address, capturedAt: new Date().toISOString() })
    out.note += `. Location ${lat.toFixed(5)}, ${lng.toFixed(5)}${acc != null ? ` (within ${acc} m)` : ''}${out.address ? `: ${out.address}` : ''}`
  }
  if (wanted.includes('photo')) {
    const photo = body.photo
    if (typeof photo !== 'string' || !/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(photo)) throw badRequest('Take a live photo to sign this document')
    if (photo.length > MAX_PHOTO_CHARS) throw badRequest('The photo is too large')
    out.photo = text(photo)
    out.note += '. Live photo captured'
  }
  return out
}

// POST /api/sign/:token/address  { lat, lng } -> { address }   (signers asked for their location only)
router.post(
  '/:token/address',
  handle(async (req, res) => {
    const me = await signerWhoCanSign(req.params.token)
    if (!String(me.Captures || '').includes('location')) throw new HttpError(409, 'This signer is not asked for a location')
    const { lat, lng } = req.body ?? {}
    if (!validPoint(lat, lng)) throw badRequest('Send the coordinates as numbers: { lat, lng }')
    res.json({ address: await reverseGeocode(+lat.toFixed(6), +lng.toFixed(6)) })
  }),
)

// Identity checks happen only while this signer may sign
async function signerWhoCanSign(token) {
  const me = await findSigner(token)
  if (me.Kind === 'reviewer') throw new HttpError(409, 'Reviewers approve the document instead of signing it.')
  const view = await signingView(me)
  if (!view.canSign) throw new HttpError(409, view.blockedReason || 'This document cannot be signed right now.')
  return me
}

// POST /api/sign/:token/verify/start  { method, aadhaar?, consent? }
router.post(
  '/:token/verify/start',
  handle(async (req, res) => {
    res.json(await startVerification(await signerWhoCanSign(req.params.token), req.body))
  }),
)

// POST /api/sign/:token/verify/complete  { challengeId, code? | capture? | certificateId + pin }
router.post(
  '/:token/verify/complete',
  handle(async (req, res) => {
    res.json(await completeVerification(await signerWhoCanSign(req.params.token), req.body))
  }),
)

/*
 * POST /api/sign/:token/sign
 *   { signature: "data:image/png;base64,...", type: "draw" | "type" | "stamp", consent: true,
 *     method, challengeId (after /verify for every method but Clickwrap), acceptedName (Clickwrap),
 *     location: { lat, lng, accuracy } and photo: "data:image/jpeg;base64,..." when the workflow asks for them }
 */
router.post(
  '/:token/sign',
  handle(async (req, res) => {
    const me = await findSigner(req.params.token)
    const { signature, type, consent, method, challengeId, acceptedName } = req.body ?? {}
    const captured = await cleanCaptures(me, req.body ?? {})
    if (consent !== true) throw badRequest('Please agree to sign electronically')
    if (!['draw', 'type', 'stamp'].includes(type)) throw badRequest('Signature type must be draw, type or stamp')
    if (typeof signature !== 'string' || !/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(signature)) throw badRequest('The signature image is not valid')
    if (signature.length > MAX_SIGNATURE_CHARS) throw badRequest('The signature image is too large')

    if (me.Kind === 'reviewer') throw new HttpError(409, 'Reviewers approve the document instead of signing it.')
    const adopted = type === 'stamp' ? 'Signature generated by the signing method' : `${type === 'type' ? 'Typed' : 'Drew'} and adopted a signature`
    await complete(me, req, {
      set: 'SignatureType = @type, SignatureImage = @signature, SignedMethod = @method, Verification = @verification, VerificationJson = @evidence, LocationJson = @location, LocationAddress = @address, PhotoImage = @photo',
      params: { type, signature: text(signature), location: captured.location, address: captured.address, photo: captured.photo },
      event: 'signed',
      // Spends the identity check in the same transaction, so one check signs once
      verify: async (run) => {
        const v = await useVerification(run, me, { method, challengeId, acceptedName })
        return {
          params: { method: v.method, verification: v.summary.slice(0, 500), evidence: text(JSON.stringify(v.evidence)) },
          detail: `${METHOD_LABELS[v.method]}: ${v.summary}. ${adopted}${captured.note}`,
        }
      },
    })
    res.json(await signingView(await findSigner(req.params.token)))
  }),
)

// POST /api/sign/:token/approve  { comment? }  (reviewers only)
router.post(
  '/:token/approve',
  handle(async (req, res) => {
    const me = await findSigner(req.params.token)
    if (me.Kind !== 'reviewer') throw new HttpError(409, 'Only reviewers approve documents. Please sign it instead.')
    const comment = typeof req.body?.comment === 'string' ? req.body.comment.trim().slice(0, 1000) : ''
    await complete(me, req, {
      set: 'ReviewComment = @comment',
      params: { comment: comment || null },
      event: 'approved',
      detail: comment ? `Approved: ${comment}` : 'Approved the document',
    })
    res.json(await signingView(await findSigner(req.params.token)))
  }),
)

/*
 * Marks a signer as signed (or a reviewer as approved), then either finishes the contract or
 * invites whoever is next. `set` adds columns to the update.
 */
async function complete(me, req, { set, params, event, detail, verify }) {
  const view = await signingView(me)
  const done = me.Kind === 'reviewer' ? 'approved' : 'signed'
  if (me.Signed) throw new HttpError(409, `You have already ${done} this document.`)
  if (me.DeclinedAt) throw new HttpError(409, `You ${me.Kind === 'reviewer' ? 'rejected' : 'declined'} this document.`)
  if (!view.canSign) throw new HttpError(409, view.blockedReason || 'This document cannot be completed right now.')

  const completed = await transaction(async (run) => {
    // Locks the contract row first, so participants of the same contract complete one at a time.
    // Without this, two last signers signing at once could each miss the other's uncommitted
    // signature (read-committed snapshot: nobody finishes the contract) or deadlock.
    await run(`SELECT Id FROM ${t.Contracts} WITH (UPDLOCK, HOLDLOCK) WHERE Id = @id`, { id: me.ContractId })
    if (verify) {
      const extra = await verify(run)
      params = { ...params, ...extra.params }
      detail = extra.detail
    }
    const updated = await run(
      `UPDATE ${t.ContractSigners}
       SET Signed = 1, SignedAt = SYSUTCDATETIME(), SignedIp = @ip, SignedUserAgent = @agent, ${set}
       OUTPUT inserted.Id
       WHERE ContractId = @id AND SignerOrder = @order AND Signed = 0 AND DeclinedAt IS NULL`,
      {
        id: me.ContractId,
        order: me.SignerOrder,
        ip: (req.ip || '').replace(/^::ffff:/, '').slice(0, 64),
        agent: (req.get('user-agent') || '').slice(0, 400),
        ...params,
      },
    )
    if (!updated.length) throw new HttpError(409, `You have already ${done} this document.`)
    await logEvent(run, { contractId: me.ContractId, signerOrder: me.SignerOrder, event, detail, req })
    // Only the request that finishes last gets a row back here, so finalizing happens exactly once
    const finished = await run(
      `UPDATE ${t.Contracts} SET Status = N'completed', CompletedAt = SYSUTCDATETIME()
       OUTPUT inserted.Id
       WHERE Id = @id AND Status = N'incomplete'
         AND NOT EXISTS (SELECT 1 FROM ${t.ContractSigners} WHERE ContractId = @id AND Signed = 0)`,
      { id: me.ContractId },
    )
    if (finished.length) {
      await logEvent(run, {
        contractId: me.ContractId,
        event: 'completed',
        detail: 'All required participants completed signing',
        req,
      })
    }
    return finished.length > 0
  })

  if (completed) {
    // PDFs and completion emails are produced after the response, with automatic retries,
    // so a slow SMTP server or proxy timeout cannot cut finalizing off half way
    finalizeInBackground(me.ContractId, req)
  } else {
    await inviteNext(me.ContractId, req)
  }
}

// POST /api/sign/:token/decline  { reason }
router.post(
  '/:token/decline',
  handle(async (req, res) => {
    const me = await findSigner(req.params.token)
    const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim().slice(0, 1000) : ''
    const reviewer = me.Kind === 'reviewer'
    if (!reason) throw badRequest(`Please tell the sender why you are ${reviewer ? 'rejecting' : 'declining'}`)
    if (me.Signed) throw new HttpError(409, `You have already ${reviewer ? 'approved' : 'signed'} this document.`)
    if (me.Status !== 'incomplete') throw new HttpError(409, 'This contract is no longer open for signing.')

    await transaction(async (run) => {
      const updated = await run(
        `UPDATE ${t.ContractSigners} SET DeclinedAt = SYSUTCDATETIME(), DeclineReason = @reason
         OUTPUT inserted.Id WHERE ContractId = @id AND SignerOrder = @order AND Signed = 0 AND DeclinedAt IS NULL`,
        { id: me.ContractId, order: me.SignerOrder, reason },
      )
      if (!updated.length) throw new HttpError(409, 'This contract is no longer open for signing.')
      await run(`UPDATE ${t.Contracts} SET Status = N'declined' WHERE Id = @id AND Status = N'incomplete'`, { id: me.ContractId })
      await logEvent(run, { contractId: me.ContractId, signerOrder: me.SignerOrder, event: reviewer ? 'rejected' : 'declined', detail: reason, req })
    })

    if (me.SenderEmail) {
      await sendSigningDeclined({ to: me.SenderEmail, name: me.SenderName, contractName: me.ContractName, signerName: me.Name, reason, review: reviewer }).catch(
        () => {},
      )
    }
    res.json(await signingView(await findSigner(req.params.token)))
  }),
)

export default router
