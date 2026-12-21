package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ErrRoleSourceReviewRequired means an existing global assignment has no
// trustworthy origin. Never infer that it is safe to remove or adopt it.
var ErrRoleSourceReviewRequired = errors.New("global role source requires administrator review")

// DirectorySessionRoleState keeps effective roles and their directory provenance
// together so authentication cannot combine different reconciliation snapshots.
type DirectorySessionRoleState struct {
	IdentityKey    string
	GlobalRoles    []string
	DirectoryRoles []string
	TenantRoles    []string
}

// ReadDirectorySessionRoleState uses one MVCC snapshot and one observation time.
// A concurrent reconciliation cannot provide newer provenance for older roles.
// The enabled identity's immutable external key is returned in that snapshot;
// the verifier compares it with current directory evidence before using roles.
func (s *Store) ReadDirectorySessionRoleState(ctx context.Context, user uuid.UUID, email string) (DirectorySessionRoleState, error) {
	return readDirectorySessionRoleState(ctx, s.db, user, email)
}

func readDirectorySessionRoleState(ctx context.Context, q roleStateQuerier, user uuid.UUID, email string) (DirectorySessionRoleState, error) {
	var out DirectorySessionRoleState
	if user == uuid.Nil || email == "" {
		return out, errors.New("active directory identity required")
	}
	var ambiguous bool
	var global, directory, tenant pq.StringArray
	err := q.QueryRowContext(ctx, `WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS at)
SELECT
 u.external_id,
 EXISTS(SELECT 1 FROM user_roles ur WHERE ur.user_id=u.id AND ur.tenant_id IS NULL AND
   (NOT EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id)
    OR EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id AND g.source='legacy_unknown'))),
 ARRAY(SELECT DISTINCT lower(r.name) FROM user_roles ur JOIN roles r ON r.id=ur.role_id
   WHERE ur.user_id=u.id AND ur.tenant_id IS NULL AND (ur.expires_at IS NULL OR ur.expires_at>observed.at)
   AND EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id AND (g.expires_at IS NULL OR g.expires_at>observed.at)) ORDER BY lower(r.name)),
 ARRAY(SELECT DISTINCT lower(r.name) FROM user_roles ur JOIN roles r ON r.id=ur.role_id JOIN global_role_sources g ON g.assignment_id=ur.id
   WHERE ur.user_id=u.id AND ur.tenant_id IS NULL AND g.source='directory'
   AND (ur.expires_at IS NULL OR ur.expires_at>observed.at) AND (g.expires_at IS NULL OR g.expires_at>observed.at) ORDER BY lower(r.name)),
 ARRAY(SELECT DISTINCT lower(r.name) FROM user_roles ur JOIN roles r ON r.id=ur.role_id
   WHERE ur.user_id=u.id AND ur.tenant_id IS NOT NULL AND (ur.expires_at IS NULL OR ur.expires_at>observed.at) ORDER BY lower(r.name))
FROM users u CROSS JOIN observed
WHERE u.id=$1 AND u.auth_provider='ldap' AND u.disabled_at IS NULL AND lower(u.email)=lower($2)`, user, email).Scan(&out.IdentityKey, &ambiguous, &global, &directory, &tenant)
	if err != nil {
		return out, fmt.Errorf("active directory identity required: %w", err)
	}
	if ambiguous {
		return out, ErrRoleSourceReviewRequired
	}
	out.GlobalRoles = append([]string{}, global...)
	out.DirectoryRoles = append([]string{}, directory...)
	out.TenantRoles = append([]string{}, tenant...)
	return out, nil
}

// ListDirectoryGlobalRoles reads attributed directory grants only. Ambiguous
// assignments block verification rather than being adopted as manual grants.
func (s *Store) ListDirectoryGlobalRoles(ctx context.Context, user uuid.UUID) ([]string, error) {
	var ambiguous bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles ur WHERE ur.user_id=$1 AND ur.tenant_id IS NULL AND (NOT EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id) OR EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id AND g.source='legacy_unknown')))`, user).Scan(&ambiguous); err != nil {
		return nil, err
	}
	if ambiguous {
		return nil, ErrRoleSourceReviewRequired
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id JOIN global_role_sources g ON g.assignment_id=ur.id WHERE ur.user_id=$1 AND ur.tenant_id IS NULL AND g.source='directory' AND (g.expires_at IS NULL OR g.expires_at>clock_timestamp()) ORDER BY r.name`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var role string
		if err = rows.Scan(&role); err != nil {
			return nil, err
		}
		out = append(out, role)
	}
	return out, rows.Err()
}

// ReconcileDirectoryRoleSources changes directory attribution while preserving
// independent grants. The user lock serializes global role replacements.
func (s *Store) ReconcileDirectoryRoleSources(ctx context.Context, user uuid.UUID, roles []string) error {
	_, err := s.reconcileDirectoryRoleSources(ctx, user, "", "", roles)
	return err
}

// ReconcileDirectorySignIn binds role writes/readback to the identity verified
// by the LDAP login. A later migration, rename or disablement cannot redirect
// the earlier login's role claims to a different account binding.
func (s *Store) ReconcileDirectorySignIn(ctx context.Context, user uuid.UUID, key, email string, roles []string) (DirectorySessionRoleState, error) {
	if key == "" || email == "" {
		return DirectorySessionRoleState{}, ErrInvalidCredentials
	}
	return s.reconcileDirectoryRoleSources(ctx, user, key, email, roles)
}

func (s *Store) reconcileDirectoryRoleSources(ctx context.Context, user uuid.UUID, key, email string, roles []string) (DirectorySessionRoleState, error) {
	var state DirectorySessionRoleState
	if user == uuid.Nil {
		return state, errors.New("user id required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return state, err
	}
	defer tx.Rollback()
	var id uuid.UUID
	if err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id=$1 AND auth_provider='ldap' AND disabled_at IS NULL AND ($2='' OR (external_id=$2 AND lower(email)=lower($3))) FOR UPDATE`, user, key, email).Scan(&id); err != nil {
		return state, fmt.Errorf("active matching directory identity required: %w", err)
	}
	var ambiguous bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles ur WHERE ur.user_id=$1 AND ur.tenant_id IS NULL AND (NOT EXISTS (SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id) OR EXISTS (SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id AND g.source='legacy_unknown')))`, user).Scan(&ambiguous); err != nil {
		return state, err
	}
	if ambiguous {
		return state, ErrRoleSourceReviewRequired
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM global_role_sources g USING user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1 AND ur.tenant_id IS NULL AND g.source='directory'`, user); err != nil {
		return state, err
	}
	for _, name := range sanitizeRoles(roles) {
		roleID, err := s.ensureRole(ctx, tx, name)
		if err != nil {
			return state, err
		}
		var assignment uuid.UUID
		if err = tx.QueryRowContext(ctx, `INSERT INTO user_roles(user_id,role_id,tenant_id,assigned_by,expires_at) VALUES($1,$2,NULL,NULL,NULL) ON CONFLICT (user_id,role_id) WHERE tenant_id IS NULL DO UPDATE SET role_id=EXCLUDED.role_id RETURNING id`, user, roleID).Scan(&assignment); err != nil {
			return state, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO global_role_sources(assignment_id,source) VALUES($1,'directory') ON CONFLICT DO NOTHING`, assignment); err != nil {
			return state, err
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_roles ur WHERE ur.user_id=$1 AND ur.tenant_id IS NULL AND NOT EXISTS(SELECT 1 FROM global_role_sources g WHERE g.assignment_id=ur.id)`, user); err != nil {
		return state, err
	}
	// Existing authorization queries read this projection. A permanent source
	// keeps the role active; otherwise the last independent deadline applies.
	if _, err = tx.ExecContext(ctx, `UPDATE user_roles ur SET expires_at=p.expires_at FROM (SELECT g.assignment_id, CASE WHEN bool_or(g.expires_at IS NULL) THEN NULL ELSE max(g.expires_at) END AS expires_at FROM global_role_sources g JOIN user_roles a ON a.id=g.assignment_id WHERE a.user_id=$1 AND a.tenant_id IS NULL GROUP BY g.assignment_id) p WHERE ur.id=p.assignment_id`, user); err != nil {
		return state, err
	}
	if key != "" {
		state, err = readDirectorySessionRoleState(ctx, tx, user, email)
		if err != nil {
			return DirectorySessionRoleState{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return DirectorySessionRoleState{}, err
	}
	return state, nil
}
