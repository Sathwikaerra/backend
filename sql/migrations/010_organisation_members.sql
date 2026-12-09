/*
  Migration 010 - users can belong to several organisations, and admins can invite people
  ----------------------------------------------------------------------------------------
  Run in SSMS against your database, or: npm run db:migrate
  Safe to re-run.

  - OrganisationMembers: who belongs to which organisation, and their role there.
    Users.OrganisationId stays, and now means "the organisation this user last worked in"
    (the one a new login opens). Users.Role is no longer used: the role lives on the membership.
  - OrganisationInvites: emailed invitations to join an organisation.
*/

IF OBJECT_ID(N'eSign.OrganisationMembers', N'U') IS NULL
CREATE TABLE eSign.OrganisationMembers (
  OrganisationId  NVARCHAR(32)  NOT NULL CONSTRAINT FK_OrganisationMembers_Organisations REFERENCES eSign.Organisations (Id) ON DELETE CASCADE,
  UserId          NVARCHAR(32)  NOT NULL CONSTRAINT FK_OrganisationMembers_Users REFERENCES eSign.Users (Id) ON DELETE CASCADE,
  Role            NVARCHAR(20)  NOT NULL CONSTRAINT DF_OrganisationMembers_Role DEFAULT N'member'
                                CONSTRAINT CK_OrganisationMembers_Role CHECK (Role IN (N'admin', N'member')),
  JoinedAt        DATETIME2(0)  NOT NULL CONSTRAINT DF_OrganisationMembers_JoinedAt DEFAULT SYSUTCDATETIME(),
  CONSTRAINT PK_OrganisationMembers PRIMARY KEY (OrganisationId, UserId)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrganisationMembers_User' AND object_id = OBJECT_ID(N'eSign.OrganisationMembers'))
  CREATE INDEX IX_OrganisationMembers_User ON eSign.OrganisationMembers (UserId);
GO

/* Every existing user becomes a member of the organisation they are in today, with their current role */
INSERT INTO eSign.OrganisationMembers (OrganisationId, UserId, Role, JoinedAt)
SELECT u.OrganisationId, u.Id, u.Role, u.CreatedAt
FROM eSign.Users u
WHERE NOT EXISTS (SELECT 1 FROM eSign.OrganisationMembers m WHERE m.OrganisationId = u.OrganisationId AND m.UserId = u.Id);
GO

IF OBJECT_ID(N'eSign.OrganisationInvites', N'U') IS NULL
CREATE TABLE eSign.OrganisationInvites (
  Id              NVARCHAR(32)  NOT NULL CONSTRAINT PK_OrganisationInvites PRIMARY KEY,
  OrganisationId  NVARCHAR(32)  NOT NULL CONSTRAINT FK_OrganisationInvites_Organisations REFERENCES eSign.Organisations (Id) ON DELETE CASCADE,
  Email           NVARCHAR(320) NOT NULL,                       -- stored lower-case
  Role            NVARCHAR(20)  NOT NULL CONSTRAINT CK_OrganisationInvites_Role CHECK (Role IN (N'admin', N'member')),
  TokenHash       CHAR(64)      NOT NULL CONSTRAINT UQ_OrganisationInvites_Token UNIQUE,   -- sha256 of the emailed token, never the token
  InvitedBy       NVARCHAR(32)  NULL CONSTRAINT FK_OrganisationInvites_Users REFERENCES eSign.Users (Id),
  CreatedAt       DATETIME2(0)  NOT NULL CONSTRAINT DF_OrganisationInvites_CreatedAt DEFAULT SYSUTCDATETIME(),
  ExpiresAt       DATETIME2(0)  NOT NULL,
  AcceptedAt      DATETIME2(0)  NULL,
  AcceptedBy      NVARCHAR(32)  NULL,
  RevokedAt       DATETIME2(0)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_OrganisationInvites_Org' AND object_id = OBJECT_ID(N'eSign.OrganisationInvites'))
  CREATE INDEX IX_OrganisationInvites_Org ON eSign.OrganisationInvites (OrganisationId, CreatedAt DESC);
GO
