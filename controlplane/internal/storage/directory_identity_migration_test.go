package storage

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func mustMigrationReadTx(t *testing.T, s *Store) *sql.Tx {
	t.Helper()
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func TestDirectoryLegacyMigrationDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	actor, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLocal, Password: "isolated-fixture-only", Roles: []string{"admin"}})
	require.NoError(t, err)
	user, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLDAP, Roles: []string{"operator"}})
	require.NoError(t, err)
	deadline := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	_, err = s.db.ExecContext(ctx, `UPDATE user_roles SET expires_at=$2 WHERE user_id=$1`, user.ID, deadline)
	require.NoError(t, err)
	_, err = s.db.ExecContext(ctx, `UPDATE global_role_sources g SET expires_at=$2 FROM user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1`, user.ID, deadline)
	require.NoError(t, err)
	require.NoError(t, s.ReconcileDirectoryRoleSources(ctx, user.ID, []string{"viewer"}))
	session, err := s.IssueSession(ctx, user.ID, time.Hour, "fixture", "127.0.0.1")
	require.NoError(t, err)
	state, err := s.ReadDirectoryMigrationState(ctx, user.ID)
	require.NoError(t, err)
	key := "ldap:v1:" + sha256Hex(uuid.NewString())
	require.ErrorIs(t, s.MigrateDirectoryIdentity(ctx, user.ID, user.ID, state.Revision, key, "Cannot migrate myself"), ErrGlobalRoleAuthority)
	require.ErrorIs(t, s.MigrateDirectoryIdentity(ctx, actor.ID, user.ID, "stale", key, "Do not migrate stale review"), ErrGovernanceConflict)
	_, err = s.db.ExecContext(ctx, `UPDATE user_roles SET expires_at=clock_timestamp()-interval '1 minute' WHERE user_id=$1`, actor.ID)
	require.NoError(t, err)
	require.ErrorIs(t, s.MigrateDirectoryIdentity(ctx, actor.ID, user.ID, state.Revision, key, "Expired admin cannot migrate"), ErrGlobalRoleAuthority)
	_, err = s.db.ExecContext(ctx, `UPDATE user_roles SET expires_at=NULL WHERE user_id=$1`, actor.ID)
	require.NoError(t, err)
	other, err := s.ResolveDirectoryUser(ctx, key, uuid.NewString()+"@example.invalid", "Collision fixture")
	require.NoError(t, err)
	require.NotEqual(t, other.ID, user.ID)
	require.ErrorIs(t, s.MigrateDirectoryIdentity(ctx, actor.ID, user.ID, state.Revision, key, "No subject collision allowed"), ErrGovernanceConflict)
	var count int
	require.NoError(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM authentication_identity_migrations WHERE user_id=$1`, user.ID).Scan(&count))
	require.Zero(t, count)
	valid, _, err := s.ValidateSessionToken(ctx, session.Token)
	require.NoError(t, err, "failed migrations must preserve session")
	require.NotNil(t, valid)
	key = "ldap:v1:" + sha256Hex(uuid.NewString())
	// A real database audit failure must roll back every preceding write.
	before, err := globalRoleAuditSnapshot(ctx, mustMigrationReadTx(t, s), user.ID)
	require.NoError(t, err)
	trigger := "directory_migration_failure_" + uuid.New().String()[:8]
	_, err = s.db.ExecContext(ctx, `CREATE FUNCTION `+trigger+`() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.user_id='`+user.ID.String()+`'::uuid THEN RAISE EXCEPTION 'isolated audit write failure'; END IF; RETURN NEW; END $$`)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = s.db.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS `+trigger+`() CASCADE`) })
	_, err = s.db.ExecContext(ctx, `CREATE TRIGGER `+trigger+` BEFORE INSERT ON authentication_identity_migrations FOR EACH ROW EXECUTE FUNCTION `+trigger+`()`)
	require.NoError(t, err)
	require.ErrorContains(t, s.MigrateDirectoryIdentity(ctx, actor.ID, user.ID, state.Revision, key, "Audit failure must preserve all prior state"), "isolated audit write failure")
	retained, err := s.ReadDirectoryMigrationState(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, state, retained)
	afterFailure, err := globalRoleAuditSnapshot(ctx, mustMigrationReadTx(t, s), user.ID)
	require.NoError(t, err)
	require.JSONEq(t, before, afterFailure)
	valid, _, err = s.ValidateSessionToken(ctx, session.Token)
	require.NoError(t, err)
	require.NotNil(t, valid)
	require.NoError(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM authentication_identity_migrations WHERE user_id=$1`, user.ID).Scan(&count))
	require.Zero(t, count)
	_, err = s.db.ExecContext(ctx, `DROP FUNCTION `+trigger+`() CASCADE`)
	require.NoError(t, err)
	require.NoError(t, s.MigrateDirectoryIdentity(ctx, actor.ID, user.ID, state.Revision, key, "Directory owner independently verified employee identity"))
	bound, err := s.ResolveDirectoryUser(ctx, key, user.Email, "Same employee")
	require.NoError(t, err)
	require.Equal(t, user.ID, bound.ID)
	roles, err := s.ListUserRoles(ctx, user.ID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"operator", "viewer"}, roles)
	var actual time.Time
	require.NoError(t, s.db.QueryRowContext(ctx, `SELECT g.expires_at FROM global_role_sources g JOIN user_roles ur ON ur.id=g.assignment_id JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=$1 AND r.name='operator'`, user.ID).Scan(&actual))
	require.True(t, deadline.Equal(actual))
	valid, _, err = s.ValidateSessionToken(ctx, session.Token)
	require.NoError(t, err)
	require.Nil(t, valid, "a committed migration must revoke the prior session")
	var auditedActor uuid.UUID
	require.NoError(t, s.db.QueryRowContext(ctx, `SELECT actor_id FROM authentication_identity_migrations WHERE user_id=$1 AND old_external_id=$2 AND new_external_id=$3`, user.ID, state.LegacyKey, key).Scan(&auditedActor))
	require.Equal(t, actor.ID, auditedActor)
	_, err = s.ReadDirectoryMigrationState(ctx, user.ID)
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
	// Removal of current directory membership cannot erase independent grants.
	require.NoError(t, s.ReconcileDirectoryRoleSources(ctx, user.ID, []string{}))
	roles, err = s.ListUserRoles(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"operator"}, roles)
}

func TestDirectoryMigrationRejectsIneligibleAccountsDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	local, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLocal, Password: "isolated-fixture-only"})
	require.NoError(t, err)
	_, err = s.ReadDirectoryMigrationState(ctx, local.ID)
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
	disabled, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLDAP})
	require.NoError(t, err)
	require.NoError(t, s.SetUserDisabled(ctx, disabled.ID, true))
	_, err = s.ReadDirectoryMigrationState(ctx, disabled.ID)
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
	bound, err := s.ResolveDirectoryUser(ctx, "ldap:v1:"+sha256Hex(uuid.NewString()), uuid.NewString()+"@example.invalid", "Already bound fixture")
	require.NoError(t, err)
	_, err = s.ReadDirectoryMigrationState(ctx, bound.ID)
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
}
