import { Router } from 'express'
import { query, transaction, t } from '../db.js'
import { sendOrganisationInvite } from '../mailer.js'
import { INVITE_DAYS, ROLES, buildSession, cleanOrganisationName, hashInviteToken, newInviteToken, requireAdmin } from '../organisations.js'
import { appUrl } from '../signing.js'
import { EMAIL_RE, HttpError, badRequest, handle, newId, notFound } from '../utils.js'

/*
 * The organisation the caller is working in (the one named by their login token).
 *   GET    /api/organisation                      -> { organisation, myRole, members, invites }
 *   PATCH  /api/organisation                      { name }            admin
 *   POST   /api/organisation/invites              { email, role }     admin: emails an invitation
 *   POST   /api/organisation/invites/:id/resend                       admin: new link, emailed again
 *   DELETE /api/organisation/invites/:id                              admin: the link stops working
 *   PATCH  /api/organisation/members/:userId      { role }            admin
 *   DELETE /api/organisation/members/:userId                          admin removes someone, or anyone leaves (own id)
 */
const router = Router()

const inviteLink = (req, token) => `${appUrl(req).replace(/\/$/, '')}/invite/${token}`

async function adminCount(orgId, run = query) {
  const [{ n }] = await run(`SELECT COUNT(*) AS n FROM ${t.OrganisationMembers} WITH (UPDLOCK, HOLDLOCK) WHERE OrganisationId = @orgId AND Role = N'admin'`, { orgId })
  return n
}

async function organisationName(orgId) {
  const [org] = await query(`SELECT Name FROM ${t.Organisations} WHERE Id = @orgId`, { orgId })
  if (!org) throw notFound('Organisation')
  return org.Name
}

// Creates a fresh token for the invite, emails it, and returns the link when it could not be emailed
async function emailInvite(req, invite, orgName) {
  const token = newInviteToken()
  const [row] = await query(
    `UPDATE ${t.OrganisationInvites}
     SET TokenHash = @hash, ExpiresAt = DATEADD(DAY, @days, SYSUTCDATETIME())
     OUTPUT inserted.ExpiresAt
     WHERE Id = @id AND AcceptedAt IS NULL AND RevokedAt IS NULL`,
    { id: invite.id, hash: hashInviteToken(token), days: INVITE_DAYS },
  )
  if (!row) throw new HttpError(409, 'This invitation was already accepted or cancelled.')
  const [inviter] = await query(`SELECT Name FROM ${t.Users} WHERE Id = @id`, { id: req.user.id })
  const link = inviteLink(req, token)
  let sent = false
  try {
    sent = await sendOrganisationInvite({ to: invite.email, orgName, inviterName: inviter?.Name, role: invite.role, link, expiresAt: row.ExpiresAt })
  } catch {
    throw new HttpError(502, "We couldn't send the invitation email. Please try again in a moment.")
  }
  // Without SMTP (local development) the admin gets the link to pass on; otherwise it only goes to the invitee's inbox
  return { emailed: sent, expiresAt: row.ExpiresAt, ...(sent ? {} : { link }) }
}

// GET /api/organisation
router.get(
  '/',
  handle(async (req, res) => {
    const orgId = req.user.organisationId
    const [org] = await query(`SELECT Id, Name, CreatedAt FROM ${t.Organisations} WHERE Id = @orgId`, { orgId })
    if (!org) throw notFound('Organisation')
    const members = await query(
      `SELECT u.Id AS id, u.Name AS name, u.Email AS email, m.Role AS role, m.JoinedAt AS joinedAt, u.LastLoginAt AS lastLoginAt
       FROM ${t.OrganisationMembers} m JOIN ${t.Users} u ON u.Id = m.UserId
       WHERE m.OrganisationId = @orgId
       ORDER BY CASE m.Role WHEN N'admin' THEN 0 ELSE 1 END, u.Name`,
      { orgId },
    )
    const invites = await query(
      `SELECT i.Id AS id, i.Email AS email, i.Role AS role, i.CreatedAt AS createdAt, i.ExpiresAt AS expiresAt, u.Name AS invitedBy,
              CASE WHEN i.ExpiresAt < SYSUTCDATETIME() THEN 1 ELSE 0 END AS expired
       FROM ${t.OrganisationInvites} i LEFT JOIN ${t.Users} u ON u.Id = i.InvitedBy
       WHERE i.OrganisationId = @orgId AND i.AcceptedAt IS NULL AND i.RevokedAt IS NULL
       ORDER BY i.CreatedAt DESC`,
      { orgId },
    )
    res.json({
      organisation: { id: org.Id, name: org.Name, createdAt: org.CreatedAt },
      myRole: req.user.role,
      members: members.map((m) => ({ ...m, isMe: m.id === req.user.id })),
      invites: invites.map((i) => ({ ...i, expired: !!i.expired })),
    })
  }),
)

// PATCH /api/organisation  { name }
router.patch(
  '/',
  handle(async (req, res) => {
    requireAdmin(req)
    const name = cleanOrganisationName(req.body?.name)
    await query(`UPDATE ${t.Organisations} SET Name = @name WHERE Id = @orgId`, { name, orgId: req.user.organisationId })
    res.json({ organisation: { id: req.user.organisationId, name } })
  }),
)

// POST /api/organisation/invites  { email, role }
router.post(
  '/invites',
  handle(async (req, res) => {
    requireAdmin(req)
    const orgId = req.user.organisationId
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : ''
    if (!EMAIL_RE.test(email) || email.length > 320) throw badRequest('Enter a valid email address')
    const role = req.body?.role ?? 'member'
    if (!ROLES.includes(role)) throw badRequest('Role must be admin or member')

    const [member] = await query(
      `SELECT 1 AS found FROM ${t.OrganisationMembers} m JOIN ${t.Users} u ON u.Id = m.UserId
       WHERE m.OrganisationId = @orgId AND u.Email = @email`,
      { orgId, email },
    )
    if (member) throw new HttpError(409, `${email} is already a member of this organisation.`)

    // One open invitation per email: a new one replaces the old link
    const id = newId()
    await transaction(async (run) => {
      await run(
        `UPDATE ${t.OrganisationInvites} SET RevokedAt = SYSUTCDATETIME()
         WHERE OrganisationId = @orgId AND Email = @email AND AcceptedAt IS NULL AND RevokedAt IS NULL`,
        { orgId, email },
      )
      // Placeholder hash until emailInvite sets the real one (TokenHash is unique and never sent anywhere)
      await run(
        `INSERT INTO ${t.OrganisationInvites} (Id, OrganisationId, Email, Role, TokenHash, InvitedBy, ExpiresAt)
         VALUES (@id, @orgId, @email, @role, @hash, @userId, DATEADD(DAY, @days, SYSUTCDATETIME()))`,
        { id, orgId, email, role, hash: hashInviteToken(newInviteToken()), userId: req.user.id, days: INVITE_DAYS },
      )
    })
    try {
      const delivery = await emailInvite(req, { id, email, role }, await organisationName(orgId))
      res.status(201).json({ invite: { id, email, role }, ...delivery })
    } catch (err) {
      await query(`DELETE FROM ${t.OrganisationInvites} WHERE Id = @id`, { id })
      throw err
    }
  }),
)

async function findInvite(req) {
  const [invite] = await query(
    `SELECT Id AS id, Email AS email, Role AS role FROM ${t.OrganisationInvites}
     WHERE Id = @id AND OrganisationId = @orgId AND AcceptedAt IS NULL AND RevokedAt IS NULL`,
    { id: req.params.id, orgId: req.user.organisationId },
  )
  if (!invite) throw notFound('Invitation')
  return invite
}

// POST /api/organisation/invites/:id/resend
router.post(
  '/invites/:id/resend',
  handle(async (req, res) => {
    requireAdmin(req)
    const invite = await findInvite(req)
    res.json({ invite, ...(await emailInvite(req, invite, await organisationName(req.user.organisationId))) })
  }),
)

// DELETE /api/organisation/invites/:id
router.delete(
  '/invites/:id',
  handle(async (req, res) => {
    requireAdmin(req)
    await findInvite(req)
    await query(`UPDATE ${t.OrganisationInvites} SET RevokedAt = SYSUTCDATETIME() WHERE Id = @id`, { id: req.params.id })
    res.status(204).end()
  }),
)

// PATCH /api/organisation/members/:userId  { role }
router.patch(
  '/members/:userId',
  handle(async (req, res) => {
    requireAdmin(req)
    const role = req.body?.role
    if (!ROLES.includes(role)) throw badRequest('Role must be admin or member')
    const orgId = req.user.organisationId
    await transaction(async (run) => {
      const [member] = await run(
        `SELECT Role FROM ${t.OrganisationMembers} WITH (UPDLOCK) WHERE OrganisationId = @orgId AND UserId = @userId`,
        { orgId, userId: req.params.userId },
      )
      if (!member) throw notFound('Member')
      if (member.Role === 'admin' && role !== 'admin' && (await adminCount(orgId, run)) <= 1) {
        throw new HttpError(409, 'An organisation needs at least one admin. Make someone else an admin first.')
      }
      await run(`UPDATE ${t.OrganisationMembers} SET Role = @role WHERE OrganisationId = @orgId AND UserId = @userId`, {
        role,
        orgId,
        userId: req.params.userId,
      })
    })
    res.json({ userId: req.params.userId, role })
  }),
)

// DELETE /api/organisation/members/:userId  (an admin removing someone, or anyone leaving with their own id)
router.delete(
  '/members/:userId',
  handle(async (req, res) => {
    const orgId = req.user.organisationId
    const userId = req.params.userId
    const leaving = userId === req.user.id
    if (!leaving) requireAdmin(req)
    await transaction(async (run) => {
      const [member] = await run(
        `SELECT Role FROM ${t.OrganisationMembers} WITH (UPDLOCK) WHERE OrganisationId = @orgId AND UserId = @userId`,
        { orgId, userId },
      )
      if (!member) throw notFound('Member')
      if (member.Role === 'admin' && (await adminCount(orgId, run)) <= 1) {
        throw new HttpError(409, leaving
          ? 'You are the only admin. Make someone else an admin before you leave.'
          : 'An organisation needs at least one admin.')
      }
      await run(`DELETE FROM ${t.OrganisationMembers} WHERE OrganisationId = @orgId AND UserId = @userId`, { orgId, userId })
    })
    // Leaving: this token no longer works, so hand back a session in another of their organisations
    // (a fresh personal one if this was their last). A removed member's next request gets a 401.
    if (leaving) return res.json(await buildSession(userId))
    res.status(204).end()
  }),
)

export default router
