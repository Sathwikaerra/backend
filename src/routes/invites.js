import { Router } from 'express'
import bcrypt from 'bcryptjs'
import { query, transaction, t } from '../db.js'
import { requireAuth } from '../middleware.js'
import { buildSession, checkPassword, hashInviteToken } from '../organisations.js'
import { HttpError, handle, newId, requireString } from '../utils.js'

/*
 * Invitation links (/invite/:token in the app). The emailed token is the proof that the
 * invitee owns the email address, so accepting needs no extra email code.
 *   GET  /api/invites/:token              -> { organisation, email, role, invitedBy, expiresAt, accountExists }
 *   POST /api/invites/:token/accept-new   { name, password } -> { token, user }   (no account for that email yet)
 *   POST /api/invites/:token/accept       (signed in as the invited email)  -> { token, user } working in the new organisation
 */
const router = Router()

async function openInvite(token) {
  const [invite] = await query(
    `SELECT i.Id, i.OrganisationId, i.Email, i.Role, i.ExpiresAt, i.AcceptedAt, i.RevokedAt, o.Name AS OrgName, u.Name AS InvitedBy,
            CASE WHEN i.ExpiresAt < SYSUTCDATETIME() THEN 1 ELSE 0 END AS Expired
     FROM ${t.OrganisationInvites} i
     JOIN ${t.Organisations} o ON o.Id = i.OrganisationId
     LEFT JOIN ${t.Users} u ON u.Id = i.InvitedBy
     WHERE i.TokenHash = @hash`,
    { hash: hashInviteToken(token) },
  )
  if (!invite || invite.RevokedAt) throw new HttpError(404, 'This invitation link is not valid. Ask the organisation admin to send a new one.')
  if (invite.AcceptedAt) throw new HttpError(410, 'This invitation has already been accepted. Sign in to continue.')
  if (invite.Expired) throw new HttpError(410, 'This invitation has expired. Ask the organisation admin to send a new one.')
  return invite
}

// Marks the invite used; only one request can win, so a link works exactly once
async function claimInvite(run, invite, userId) {
  const claimed = await run(
    `UPDATE ${t.OrganisationInvites} SET AcceptedAt = SYSUTCDATETIME(), AcceptedBy = @userId
     OUTPUT inserted.Id
     WHERE Id = @id AND AcceptedAt IS NULL AND RevokedAt IS NULL AND ExpiresAt >= SYSUTCDATETIME()`,
    { id: invite.Id, userId },
  )
  if (!claimed.length) throw new HttpError(410, 'This invitation is no longer valid.')
}

// GET /api/invites/:token
router.get(
  '/:token',
  handle(async (req, res) => {
    const invite = await openInvite(req.params.token)
    const [account] = await query(`SELECT 1 AS found FROM ${t.Users} WHERE Email = @email`, { email: invite.Email })
    res.json({
      organisation: { id: invite.OrganisationId, name: invite.OrgName },
      email: invite.Email,
      role: invite.Role,
      invitedBy: invite.InvitedBy,
      expiresAt: invite.ExpiresAt,
      accountExists: !!account,
    })
  }),
)

// POST /api/invites/:token/accept-new  { name, password }
router.post(
  '/:token/accept-new',
  handle(async (req, res) => {
    const invite = await openInvite(req.params.token)
    const name = requireString(req.body?.name, 'Name')
    const password = req.body?.password
    checkPassword(password)
    const [taken] = await query(`SELECT 1 AS found FROM ${t.Users} WHERE Email = @email`, { email: invite.Email })
    if (taken) throw new HttpError(409, 'An account with this email already exists. Sign in, then open the invitation link again.')

    const userId = newId()
    const passwordHash = await bcrypt.hash(password, 10)
    await transaction(async (run) => {
      await claimInvite(run, invite, userId)
      await run(
        `INSERT INTO ${t.Users} (Id, OrganisationId, Name, Email, PasswordHash, Role)
         VALUES (@userId, @orgId, @name, @email, @passwordHash, @role)`,
        { userId, orgId: invite.OrganisationId, name, email: invite.Email, passwordHash, role: invite.Role },
      )
      await run(`INSERT INTO ${t.OrganisationMembers} (OrganisationId, UserId, Role) VALUES (@orgId, @userId, @role)`, {
        orgId: invite.OrganisationId,
        userId,
        role: invite.Role,
      })
    })
    await query(`UPDATE ${t.Users} SET LastLoginAt = SYSUTCDATETIME() WHERE Id = @id`, { id: userId })
    res.status(201).json(await buildSession(userId, invite.OrganisationId))
  }),
)

// POST /api/invites/:token/accept  (signed in)
router.post(
  '/:token/accept',
  requireAuth,
  handle(async (req, res) => {
    const invite = await openInvite(req.params.token)
    const [me] = await query(`SELECT Email FROM ${t.Users} WHERE Id = @id`, { id: req.user.id })
    if (!me || me.Email.toLowerCase() !== invite.Email.toLowerCase()) {
      throw new HttpError(403, `This invitation is for ${invite.Email}. Sign in with that email to accept it.`)
    }
    await transaction(async (run) => {
      await claimInvite(run, invite, req.user.id)
      // Already a member (e.g. added twice): keep the existing membership and role
      await run(
        `IF NOT EXISTS (SELECT 1 FROM ${t.OrganisationMembers} WHERE OrganisationId = @orgId AND UserId = @userId)
           INSERT INTO ${t.OrganisationMembers} (OrganisationId, UserId, Role) VALUES (@orgId, @userId, @role)`,
        { orgId: invite.OrganisationId, userId: req.user.id, role: invite.Role },
      )
    })
    res.json(await buildSession(req.user.id, invite.OrganisationId))
  }),
)

export default router
