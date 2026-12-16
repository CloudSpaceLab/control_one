package storage

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestDirectorySessionRoleSnapshotDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	user, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLDAP})
	require.NoError(t, err)
	require.NoError(t, s.SetUserRoles(ctx, user.ID, []string{"operator"}))
	_, err = s.db.ExecContext(ctx, `UPDATE global_role_sources g SET source='administrator' FROM user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1`, user.ID)
	require.NoError(t, err)
	require.NoError(t, s.ReconcileDirectoryRoleSources(ctx, user.ID, []string{"viewer"}))
	tenant, err := s.CreateTenant(ctx, &Tenant{ID: uuid.New(), Name: "Directory snapshot fixture " + uuid.NewString()})
	require.NoError(t, err)
	_, err = s.db.ExecContext(ctx, `INSERT INTO user_roles(user_id,role_id,tenant_id,expires_at) SELECT $1,id,$2,clock_timestamp()+interval '1 hour' FROM roles WHERE name='viewer'`, user.ID, tenant.ID)
	require.NoError(t, err)
	state, err := s.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
	require.NoError(t, err)
	require.Equal(t, []string{"operator", "viewer"}, state.GlobalRoles)
	require.Equal(t, []string{"viewer"}, state.DirectoryRoles)
	require.Equal(t, []string{"viewer"}, state.TenantRoles)
	_, err = s.ReadDirectorySessionRoleState(ctx, user.ID, "another-identity@example.invalid")
	require.Error(t, err)
	_, err = s.ReadDirectorySessionRoleState(ctx, uuid.Nil, user.Email)
	require.Error(t, err)

	// Reconciliation changes sources/projection in one transaction; every read
	// must see a complete old or new role set, never their combination.
	var workers sync.WaitGroup
	failures := make(chan error, 3)
	workers.Add(1)
	go func() {
		defer workers.Done()
		for i := 0; i < 30; i++ {
			role := "viewer"
			if i%2 == 0 {
				role = "ciso"
			}
			if e := s.ReconcileDirectoryRoleSources(ctx, user.ID, []string{role}); e != nil {
				failures <- e
				return
			}
		}
	}()
	for worker := 0; worker < 2; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; i < 40; i++ {
				snapshot, e := s.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
				if e != nil {
					failures <- e
					return
				}
				expected := append([]string{"operator"}, snapshot.DirectoryRoles...)
				sort.Strings(expected)
				if len(snapshot.DirectoryRoles) != 1 || len(snapshot.GlobalRoles) != 2 || expected[0] != snapshot.GlobalRoles[0] || expected[1] != snapshot.GlobalRoles[1] {
					failures <- fmt.Errorf("incoherent directory snapshot: global=%v directory=%v", snapshot.GlobalRoles, snapshot.DirectoryRoles)
					return
				}
			}
		}()
	}
	workers.Wait()
	close(failures)
	for failure := range failures {
		require.NoError(t, failure)
	}

	// Expired independent grants must not inherit a permanent directory source.
	_, err = s.db.ExecContext(ctx, `UPDATE global_role_sources g SET expires_at=clock_timestamp()-interval '1 second' FROM user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1 AND g.source='administrator'`, user.ID)
	require.NoError(t, err)
	require.NoError(t, s.ReconcileDirectoryRoleSources(ctx, user.ID, []string{"viewer"}))
	state, err = s.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
	require.NoError(t, err)
	require.Equal(t, []string{"viewer"}, state.GlobalRoles)

	_, err = s.db.ExecContext(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE id=$1`, user.ID)
	require.NoError(t, err)
	_, err = s.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
	require.Error(t, err)
	_, err = s.db.ExecContext(ctx, `UPDATE users SET disabled_at=NULL,auth_provider='local' WHERE id=$1`, user.ID)
	require.NoError(t, err)
	_, err = s.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
	require.Error(t, err)
	_, err = s.db.ExecContext(ctx, `UPDATE users SET auth_provider='ldap' WHERE id=$1`, user.ID)
	require.NoError(t, err)
	_, err = s.db.ExecContext(ctx, `UPDATE global_role_sources g SET source='legacy_unknown' FROM user_roles ur WHERE g.assignment_id=ur.id AND ur.user_id=$1 AND g.source='administrator'`, user.ID)
	require.NoError(t, err)
	_, err = s.ReadDirectorySessionRoleState(ctx, user.ID, user.Email)
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
}
