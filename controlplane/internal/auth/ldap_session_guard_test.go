package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type coherentDirectoryReader struct{}

func (coherentDirectoryReader) ReadSessionIdentity(context.Context, string) (*LDAPUser, error) {
	return &LDAPUser{IdentityKey: "fixture-immutable", Roles: []string{"viewer"}}, nil
}

type reconcilingDirectoryRoleStore struct {
	legacyReads int
	snapshot    *storage.DirectorySessionRoleState
	err         error
}

func (s *reconcilingDirectoryRoleStore) GetGlobalRoleState(context.Context, uuid.UUID) (storage.GlobalRoleState, error) {
	s.legacyReads++
	return storage.GlobalRoleState{Roles: []string{"admin", "viewer"}}, nil
}
func (s *reconcilingDirectoryRoleStore) ListDirectoryGlobalRoles(context.Context, uuid.UUID) ([]string, error) {
	s.legacyReads++
	return []string{"viewer"}, nil
}
func (s *reconcilingDirectoryRoleStore) ListTenantUserRoles(context.Context, uuid.UUID) ([]string, error) {
	s.legacyReads++
	return nil, nil
}
func (s *reconcilingDirectoryRoleStore) ReadDirectorySessionRoleState(context.Context, uuid.UUID, string) (storage.DirectorySessionRoleState, error) {
	if s.err != nil {
		return storage.DirectorySessionRoleState{}, s.err
	}
	if s.snapshot != nil {
		return *s.snapshot, nil
	}
	return storage.DirectorySessionRoleState{IdentityKey: "fixture-immutable", GlobalRoles: []string{"viewer"}, DirectoryRoles: []string{"viewer"}}, nil
}

func TestLDAPSessionCannotCombineRolesAcrossReconciliation(t *testing.T) {
	store := &reconcilingDirectoryRoleStore{}
	user := &storage.LocalUser{ID: uuid.New(), Email: "reviewer@example.invalid"}
	roles, err := NewLDAPSessionVerifier(coherentDirectoryReader{}, store)(context.Background(), user)
	require.NoError(t, err)
	require.Equal(t, []string{"viewer"}, roles, "a concurrent directory downgrade must not retain the older admin role")
	require.Zero(t, store.legacyReads, "directory provenance and effective roles must come from the same read")
}

func TestLDAPSessionCoherentSnapshotPreservesIndependentGrants(t *testing.T) {
	state := storage.DirectorySessionRoleState{IdentityKey: "fixture-immutable", GlobalRoles: []string{"admin", "viewer"}, DirectoryRoles: []string{"viewer"}, TenantRoles: []string{"operator"}}
	store := &reconcilingDirectoryRoleStore{snapshot: &state}
	roles, err := NewLDAPSessionVerifier(coherentDirectoryReader{}, store)(context.Background(), &storage.LocalUser{ID: uuid.New(), Email: "reviewer@example.invalid"})
	require.NoError(t, err)
	require.Equal(t, []string{"admin", "viewer", "operator"}, roles, "a separately granted administrator role must not be treated as directory membership")
	require.Zero(t, store.legacyReads)
}

func TestLDAPSessionCoherentSnapshotRejectsUnavailableOrChangedAuthority(t *testing.T) {
	user := &storage.LocalUser{ID: uuid.New(), Email: "reviewer@example.invalid"}
	for _, tc := range []struct {
		name  string
		store LDAPSessionRoleStore
	}{
		{"missing_source_aware_store", nil},
		{"storage_failure", &reconcilingDirectoryRoleStore{err: errors.New("snapshot unavailable")}},
		{"ambiguous_sources", &reconcilingDirectoryRoleStore{err: storage.ErrRoleSourceReviewRequired}},
		{"cancelled_read", &reconcilingDirectoryRoleStore{err: context.Canceled}},
		{"reassigned_email_same_roles", &reconcilingDirectoryRoleStore{snapshot: &storage.DirectorySessionRoleState{IdentityKey: "another-person", GlobalRoles: []string{"viewer"}, DirectoryRoles: []string{"viewer"}}}},
		{"legacy_email_only_account", &reconcilingDirectoryRoleStore{snapshot: &storage.DirectorySessionRoleState{IdentityKey: "ldap:reviewer@example.invalid", GlobalRoles: []string{"viewer"}, DirectoryRoles: []string{"viewer"}}}},
		{"changed_membership", &reconcilingDirectoryRoleStore{snapshot: &storage.DirectorySessionRoleState{GlobalRoles: []string{"admin"}, DirectoryRoles: []string{"admin"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roles, err := NewLDAPSessionVerifier(coherentDirectoryReader{}, tc.store)(context.Background(), user)
			require.Error(t, err)
			require.Empty(t, roles)
		})
	}
}
