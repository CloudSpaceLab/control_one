package server

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type directoryMigrationAPIStore struct {
	*roleReviewAPIStore
	err        error
	migrations int
}

func (s *directoryMigrationAPIStore) ReadDirectoryMigrationState(context.Context, uuid.UUID) (storage.DirectoryMigrationState, error) {
	return storage.DirectoryMigrationState{Email: "reviewer@example.invalid", Revision: "reviewed"}, nil
}
func (s *directoryMigrationAPIStore) MigrateDirectoryIdentity(context.Context, uuid.UUID, uuid.UUID, string, string, string) error {
	if s.err == nil {
		s.migrations++
	}
	return s.err
}

type directoryMigrationReader struct {
	ldapFixture
	err error
}

func (r *directoryMigrationReader) ReadSessionIdentity(context.Context, string) (*auth.LDAPUser, error) {
	return &auth.LDAPUser{IdentityKey: "verified-directory-key", DN: "uid=reviewer,dc=example,dc=invalid"}, r.err
}
func TestDirectoryMigrationRequiresCurrentReviewedAuthority(t *testing.T) {
	actor, target := uuid.New(), uuid.New()
	base := newPatchTestStore(uuid.New(), uuid.New())
	p := &auth.Principal{Type: "user", Subject: "directory-migration-admin", Roles: []string{"admin"}}
	base.users = map[string]*storage.User{p.Subject: {ID: actor, ExternalID: p.Subject}}
	store := &directoryMigrationAPIStore{roleReviewAPIStore: &roleReviewAPIStore{globalRoleBoundaryStore: &globalRoleBoundaryStore{tenantRoleTestStore: &tenantRoleTestStore{governanceTestStore: &governanceTestStore{patchSecurityStore: &patchSecurityStore{patchTestStore: base, allowed: true}}, global: true}}}}
	srv := newPatchTestServer(store)
	reader := &directoryMigrationReader{}
	srv.ldapProvider = reader
	call := func(method, body string) int {
		w := httptest.NewRecorder()
		srv.handleUserSubroutes(w, withPrincipal(httptest.NewRequest(method, "/api/v1/users/"+target.String()+"/directory-migration", bytes.NewBufferString(body)), p))
		return w.Code
	}
	require.Equal(t, 200, call("GET", ""))
	require.Equal(t, 400, call("POST", `{}`))
	require.Equal(t, 400, call("POST", `{"expected_revision":"reviewed","expected_identity_key":"verified-directory-key","reason":"Reviewed employee identity","preserve_existing_grants":false}`))
	require.Equal(t, 409, call("POST", `{"expected_revision":"stale","expected_identity_key":"verified-directory-key","reason":"Reviewed employee identity","preserve_existing_grants":true}`))
	require.Equal(t, 409, call("POST", `{"expected_revision":"reviewed","expected_identity_key":"another-person","reason":"Reviewed employee identity","preserve_existing_grants":true}`))
	require.Zero(t, store.migrations)
	body := `{"expected_revision":"reviewed","expected_identity_key":"verified-directory-key","reason":"Reviewed employee identity","preserve_existing_grants":true}`
	reader.err = errors.New("directory unavailable")
	require.Equal(t, 503, call("POST", body))
	require.Zero(t, store.migrations)
	reader.err = nil
	store.err = storage.ErrGovernanceConflict
	require.Equal(t, 409, call("POST", body))
	store.err = storage.ErrGlobalRoleAuthority
	require.Equal(t, 403, call("POST", body))
	store.err = nil
	require.Equal(t, 200, call("POST", body))
	require.Equal(t, 1, store.migrations)
	store.global = false
	require.Equal(t, 403, call("GET", ""))
	require.Equal(t, 403, call("POST", body))
	require.Equal(t, 1, store.migrations)
}
