package storage

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestDirectoryExecutionReadinessDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	_, calls := executionAuthorityFixture(t, s)
	legacy, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLDAP})
	require.NoError(t, err)
	bound, err := s.ResolveDirectoryUser(ctx, "ldap:v1:"+sha256Hex(uuid.NewString()), uuid.NewString()+"@example.invalid", "Bound directory fixture")
	require.NoError(t, err)
	for _, tc := range []struct {
		id    uuid.UUID
		bound bool
	}{{legacy.ID, false}, {bound.ID, true}} {
		state, e := s.ExecutionAuthorityReadiness(ctx, tc.id)
		require.NoError(t, e)
		require.True(t, state.DirectoryBacked)
		require.False(t, state.AuthenticationBacked)
		require.False(t, state.Configured, "an OIDC authority connection must not imply LDAP qualification")
		require.Equal(t, tc.bound, state.BindingPresent)
		require.Contains(t, state.Detail, "LDAP-backed unattended patch execution is blocked")
	}
	local, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLocal, Password: "isolated-readiness-fixture"})
	require.NoError(t, err)
	state, err := s.ExecutionAuthorityReadiness(ctx, local.ID)
	require.NoError(t, err)
	require.False(t, state.DirectoryBacked)
	require.False(t, state.AuthenticationBacked)
	oidc, _, err := s.PersistAuthenticationRoles(ctx, "oidc:https://execution-fixture.invalid", uuid.NewString(), uuid.NewString()+"@example.invalid", "OIDC fixture", []string{"viewer"})
	require.NoError(t, err)
	state, err = s.ExecutionAuthorityReadiness(ctx, oidc.ID)
	require.NoError(t, err)
	require.False(t, state.DirectoryBacked)
	require.True(t, state.AuthenticationBacked)
	require.True(t, state.Configured)
	require.True(t, state.BindingPresent)
	require.Zero(t, calls.Load(), "readiness describes configuration; it must never call a provider or authorize execution")
}
