package storage

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestDirectorySignInBindingDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	key := "ldap:v1:" + sha256Hex(uuid.NewString())
	u, err := s.ResolveDirectoryUser(ctx, key, uuid.NewString()+"@example.invalid", "Bound sign-in fixture")
	require.NoError(t, err)
	require.NoError(t, s.SetUserRoles(ctx, u.ID, []string{"operator"}))
	_, err = s.db.ExecContext(ctx, `UPDATE global_role_sources g SET source='administrator' FROM user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1`, u.ID)
	require.NoError(t, err)
	state, err := s.ReconcileDirectorySignIn(ctx, u.ID, key, u.Email, []string{"viewer"})
	require.NoError(t, err)
	require.Equal(t, key, state.IdentityKey)
	require.Equal(t, []string{"operator", "viewer"}, state.GlobalRoles)
	require.Equal(t, []string{"viewer"}, state.DirectoryRoles)
	before, err := s.GetGlobalRoleState(ctx, u.ID)
	require.NoError(t, err)
	for _, attempt := range []struct{ key, email string }{{"", u.Email}, {key, ""}, {"ldap:v1:" + sha256Hex(uuid.NewString()), u.Email}, {key, "another@example.invalid"}} {
		_, err = s.ReconcileDirectorySignIn(ctx, u.ID, attempt.key, attempt.email, []string{"admin"})
		require.Error(t, err)
		after, e := s.GetGlobalRoleState(ctx, u.ID)
		require.NoError(t, e)
		require.Equal(t, before, after, "failed binding must not rewrite grants")
	}
	// Hold the identity row while a previous login waits; commit a rename.
	tx, err := s.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE users SET email=$2 WHERE id=$1`, u.ID, "renamed-"+u.Email)
	require.NoError(t, err)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := s.ReconcileDirectorySignIn(bounded, u.ID, key, u.Email, []string{"admin"}); done <- e }()
	// The write cannot pass the held row lock. It must re-evaluate the email
	// after the committed change and refuse the stale login.
	select {
	case e := <-done:
		t.Fatalf("sign-in finished before locked rename committed: %v", e)
	case <-time.After(75 * time.Millisecond):
	}
	require.NoError(t, tx.Commit())
	require.Error(t, <-done)
	after, err := s.GetGlobalRoleState(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, before, after)
	state, err = s.ReconcileDirectorySignIn(ctx, u.ID, key, "renamed-"+u.Email, []string{"ciso"})
	require.NoError(t, err)
	require.Equal(t, []string{"ciso", "operator"}, state.GlobalRoles)
	require.Equal(t, []string{"ciso"}, state.DirectoryRoles)
	require.NoError(t, s.SetUserDisabled(ctx, u.ID, true))
	_, err = s.ReconcileDirectorySignIn(ctx, u.ID, key, "renamed-"+u.Email, []string{"admin"})
	require.Error(t, err)
}
