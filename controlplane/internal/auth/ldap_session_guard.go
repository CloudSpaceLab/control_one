package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/google/uuid"
)

type LDAPSessionRoleStore interface {
	ReadDirectorySessionRoleState(context.Context, uuid.UUID, string) (storage.DirectorySessionRoleState, error)
}
type LDAPSessionRoleReader interface {
	ReadSessionRoles(context.Context, string) ([]string, error)
}

// NewLDAPSessionVerifier checks current directory evidence on every request.
// A single source-aware database snapshot supplies every returned role.
// Differences block the session without rewriting global or tenant grants.
func NewLDAPSessionVerifier(directory LDAPSessionRoleReader, store LDAPSessionRoleStore) func(context.Context, *storage.LocalUser) ([]string, error) {
	return func(ctx context.Context, user *storage.LocalUser) ([]string, error) {
		if directory == nil || store == nil || user == nil {
			return nil, errors.New("LDAP session verification unavailable")
		}
		current, err := directory.ReadSessionRoles(ctx, user.Email)
		if err != nil {
			return nil, err
		}
		state, err := store.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
		if err != nil {
			return nil, err
		}
		normalize := func(in []string) map[string]bool {
			out := make(map[string]bool)
			for _, v := range in {
				out[strings.ToLower(strings.TrimSpace(v))] = true
			}
			return out
		}
		expected, stored := normalize(current), normalize(state.DirectoryRoles)
		if len(expected) != len(stored) {
			return nil, errors.New("LDAP roles changed or cannot be reconciled; sign in again")
		}
		for role := range expected {
			if !stored[role] {
				return nil, errors.New("LDAP roles changed or cannot be reconciled; sign in again")
			}
		}
		return append(state.GlobalRoles, state.TenantRoles...), nil
	}
}
