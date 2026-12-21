package storage

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/google/uuid"
)

// ResolveDirectoryUser provisions by a verified immutable directory key. It
// never adopts a legacy email-only account, merges grants or changes provider.
// Existing identities retain their user UUID across a non-colliding rename.
func (s *Store) ResolveDirectoryUser(ctx context.Context, key, email, name string) (*LocalUser, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	digest, err := hex.DecodeString(strings.TrimPrefix(key, "ldap:v1:"))
	if !strings.HasPrefix(key, "ldap:v1:") || len(digest) != 32 || err != nil || email == "" {
		return nil, ErrInvalidCredentials
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Serialize directory provisioning/renaming, including distinct immutable
	// identities claiming one email. Other authentication providers are never
	// updated here; any existing email collision is refused.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('directory-identity-provisioning-v1',0))`); err != nil {
		return nil, err
	}
	var id uuid.UUID
	var provider string
	var disabled sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT id,auth_provider,disabled_at FROM users WHERE external_id=$1 FOR UPDATE`, key).Scan(&id, &provider, &disabled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && (provider != AuthProviderLDAP || disabled.Valid) {
		return nil, ErrInvalidCredentials
	}
	var collision bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE lower(email)=$1 AND id<>$2)`, email, id).Scan(&collision); err != nil {
		return nil, err
	}
	if collision {
		return nil, ErrRoleSourceReviewRequired
	}
	if id == uuid.Nil {
		id = uuid.New()
		if _, err = tx.ExecContext(ctx, `INSERT INTO users(id,external_id,email,display_name,auth_provider) VALUES($1,$2,$3,$4,'ldap')`, id, key, email, name); err != nil {
			return nil, err
		}
	} else {
		if _, err = tx.ExecContext(ctx, `UPDATE users SET email=$2,display_name=$3 WHERE id=$1`, id, email, name); err != nil {
			return nil, err
		}
	}
	var user LocalUser
	if err = tx.QueryRowContext(ctx, `SELECT id,COALESCE(email,''),COALESCE(display_name,''),auth_provider,password_changed_at,last_login_at,disabled_at,created_at FROM users WHERE id=$1`, id).Scan(&user.ID, &user.Email, &user.DisplayName, &user.AuthProvider, &user.PasswordChangedAt, &user.LastLoginAt, &user.DisabledAt, &user.CreatedAt); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &user, nil
}
