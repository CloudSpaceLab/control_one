package storage

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"github.com/google/uuid"
)

type DirectoryMigrationState struct {
	Email     string `json:"email"`
	Revision  string `json:"revision"`
	LegacyKey string `json:"-"`
}

func readDirectoryMigrationState(ctx context.Context, q roleStateQuerier, user uuid.UUID) (DirectoryMigrationState, error) {
	var state DirectoryMigrationState
	var eligible bool
	err := q.QueryRowContext(ctx, `SELECT COALESCE(email,''),external_id,auth_provider='ldap' AND password_hash IS NULL AND disabled_at IS NULL AND external_id NOT LIKE 'ldap:v1:%' FROM users WHERE id=$1`, user).Scan(&state.Email, &state.LegacyKey, &eligible)
	if err != nil {
		return state, err
	}
	if !eligible {
		return state, ErrRoleSourceReviewRequired
	}
	roles, err := readGlobalRoleState(ctx, q, user)
	if err != nil {
		return state, err
	}
	raw, _ := json.Marshal([]string{state.Email, state.LegacyKey, roles.Revision})
	state.Revision = sha256Hex(string(raw))
	return state, nil
}
func (s *Store) ReadDirectoryMigrationState(ctx context.Context, user uuid.UUID) (DirectoryMigrationState, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return DirectoryMigrationState{}, err
	}
	defer tx.Rollback()
	state, err := readDirectoryMigrationState(ctx, tx, user)
	if err != nil {
		return state, err
	}
	return state, tx.Commit()
}

// MigrateDirectoryIdentity requires explicit independent administrator review;
// binding, grant preservation and audit receipt commit atomically. Login never
// calls this method and cannot authorize legacy grant adoption.
func (s *Store) MigrateDirectoryIdentity(ctx context.Context, actor, user uuid.UUID, expected, key, reason string) error {
	reason = strings.TrimSpace(reason)
	digest, keyErr := hex.DecodeString(strings.TrimPrefix(key, "ldap:v1:"))
	if actor == uuid.Nil || user == uuid.Nil || actor == user {
		return ErrGlobalRoleAuthority
	}
	if expected == "" || len(digest) != 32 || keyErr != nil || !strings.HasPrefix(key, "ldap:v1:") || len(reason) < 10 || len(reason) > 2000 {
		return ErrRoleSourceReviewRequired
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('directory-identity-provisioning-v1',0))`); err != nil {
		return err
	}
	ids := []string{actor.String(), user.String()}
	sort.Strings(ids)
	for _, id := range ids {
		var locked uuid.UUID
		if err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id=$1 AND disabled_at IS NULL FOR UPDATE`, id).Scan(&locked); err != nil {
			return ErrGlobalRoleAuthority
		}
	}
	var allowed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=$1 AND ur.tenant_id IS NULL AND r.name='admin' AND (ur.expires_at IS NULL OR ur.expires_at>clock_timestamp()))`, actor).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrGlobalRoleAuthority
	}
	state, err := readDirectoryMigrationState(ctx, tx, user)
	if err != nil {
		return err
	}
	if state.Revision != expected {
		return ErrGovernanceConflict
	}
	var collision bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id<>$1 AND (external_id=$2 OR lower(email)=lower($3)))`, user, key, state.Email).Scan(&collision); err != nil {
		return err
	}
	if collision {
		return ErrGovernanceConflict
	}
	var mixed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles ur WHERE user_id=$1 AND tenant_id IS NULL AND (SELECT count(*) FROM global_role_sources g WHERE g.assignment_id=ur.id)>1 AND EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id AND g.source IN ('legacy_unknown','provisioning')))`, user).Scan(&mixed); err != nil {
		return err
	}
	if mixed {
		return ErrRoleSourceReviewRequired
	}
	before, err := globalRoleAuditSnapshot(ctx, tx, user)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO global_role_sources(assignment_id,source,expires_at) SELECT id,'legacy_unknown',expires_at FROM user_roles ur WHERE user_id=$1 AND tenant_id IS NULL AND NOT EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id)`, user); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE global_role_sources g SET source='administrator',grant_id=gen_random_uuid() FROM user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1 AND ur.tenant_id IS NULL AND g.source IN ('legacy_unknown','provisioning')`, user); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE users SET external_id=$2 WHERE id=$1`, user, key); err != nil {
		return err
	}
	if err = projectGlobalRoleSources(ctx, tx, user); err != nil {
		return err
	}
	after, err := globalRoleAuditSnapshot(ctx, tx, user)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO authentication_identity_migrations(actor_id,user_id,old_external_id,new_external_id,authority_sha256,reason,previous_grants,current_grants) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb)`, actor, user, state.LegacyKey, key, sha256Hex("ldap:"+key), reason, before, after); err != nil {
		return err
	}
	// Existing sessions must sign in against the newly reviewed binding.
	if _, err = tx.ExecContext(ctx, `UPDATE user_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, user); err != nil {
		return err
	}
	return tx.Commit()
}
