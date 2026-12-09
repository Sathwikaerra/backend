import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import { config } from './config.js'
import { query, transaction, t } from './db.js'
import { HttpError, badRequest, newId } from './utils.js'

/*
 * Organisations and memberships.
 * A user can belong to several organisations (eSign.OrganisationMembers), each with its own role.
 * The login token names ONE of them: every API request works inside that organisation only.
 * Users.OrganisationId remembers the organisation the user last worked in, so a new login reopens it.
 */

export const ROLES = ['admin', 'member']
export const INVITE_DAYS = 7

export const hashInviteToken = (token) => crypto.createHash('sha256').update(String(token)).digest('hex')
export const newInviteToken = () => crypto.randomBytes(32).toString('base64url')

// Same rules as sign-up
export function checkPassword(password) {
  if (typeof password !== 'string' || password.length < 8) throw badRequest('Password must be at least 8 characters')
  if (password.length > 128) throw badRequest('Password must be at most 128 characters')
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) throw badRequest('Password must contain letters and numbers')
}

export function cleanOrganisationName(value) {
  const name = typeof value === 'string' ? value.trim() : ''
  if (!name) throw badRequest('Enter the organisation name')
  if (name.length > 200) throw badRequest('The organisation name must be at most 200 characters')
  return name
}

// Every organisation the user belongs to, oldest membership first
export function listMemberships(userId) {
  return query(
    `SELECT o.Id AS id, o.Name AS name, m.Role AS role, m.JoinedAt AS joinedAt
     FROM ${t.OrganisationMembers} m JOIN ${t.Organisations} o ON o.Id = m.OrganisationId
     WHERE m.UserId = @userId
     ORDER BY m.JoinedAt, o.Name`,
    { userId },
  )
}

// Creates an organisation with `userId` as its first admin. Runs inside the caller's transaction when `run` is given.
export async function createOrganisation(name, userId, run = query) {
  const orgId = newId()
  await run(`INSERT INTO ${t.Organisations} (Id, Name) VALUES (@orgId, @name)`, { orgId, name })
  await run(`INSERT INTO ${t.OrganisationMembers} (OrganisationId, UserId, Role) VALUES (@orgId, @userId, N'admin')`, { orgId, userId })
  return orgId
}

/*
 * The user as the frontend sees it, working inside `orgId`:
 *   { id, name, email, role, organisation: { id, name }, organisations: [{ id, name, role }] }
 */
export async function describeUser(userId, orgId) {
  const [user] = await query(`SELECT Id, Name, Email, IsActive FROM ${t.Users} WHERE Id = @userId`, { userId })
  if (!user || !user.IsActive) throw new HttpError(401, 'This account is not active.')
  const organisations = await listMemberships(userId)
  const current = organisations.find((o) => o.id === orgId)
  if (!current) throw new HttpError(401, 'You no longer have access to this organisation. Please sign in again.')
  return {
    id: user.Id,
    name: user.Name,
    email: user.Email,
    role: current.role,
    organisation: { id: current.id, name: current.name },
    organisations: organisations.map(({ id, name, role }) => ({ id, name, role })),
  }
}

/*
 * Signs the user in to one of their organisations and returns { token, user }.
 * `preferredOrgId` (when given) must be one of theirs; otherwise the last-used organisation opens,
 * or their first one. Someone left with no organisation at all gets a fresh personal one.
 */
export async function buildSession(userId, preferredOrgId = null) {
  const [user] = await query(`SELECT Id, Name, OrganisationId, IsActive FROM ${t.Users} WHERE Id = @userId`, { userId })
  if (!user || !user.IsActive) throw new HttpError(401, 'This account is not active.')

  let organisations = await listMemberships(userId)
  if (preferredOrgId && !organisations.some((o) => o.id === preferredOrgId)) {
    throw new HttpError(403, 'You are not a member of that organisation.')
  }
  if (!organisations.length) {
    await transaction((run) => createOrganisation(`${user.Name}'s Organisation`.slice(0, 200), userId, run))
    organisations = await listMemberships(userId)
  }
  const chosen =
    organisations.find((o) => o.id === preferredOrgId) ?? organisations.find((o) => o.id === user.OrganisationId) ?? organisations[0]
  if (chosen.id !== user.OrganisationId) {
    await query(`UPDATE ${t.Users} SET OrganisationId = @orgId WHERE Id = @userId`, { orgId: chosen.id, userId })
  }

  const token = jwt.sign({ sub: userId, org: chosen.id }, config.jwt.secret, { expiresIn: config.jwt.expiresIn })
  return { token, user: await describeUser(userId, chosen.id) }
}

// The caller's role in the organisation of their token, or a 401 when they are no longer a member
export async function membershipRole(userId, orgId) {
  const [row] = await query(
    `SELECT m.Role FROM ${t.OrganisationMembers} m JOIN ${t.Users} u ON u.Id = m.UserId
     WHERE m.UserId = @userId AND m.OrganisationId = @orgId AND u.IsActive = 1`,
    { userId, orgId },
  )
  return row?.Role ?? null
}

export function requireAdmin(req) {
  if (req.user.role !== 'admin') throw new HttpError(403, 'Only organisation admins can do this.')
}
