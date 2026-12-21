package storage

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestDirectoryImmutableIdentityDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	key := "ldap:v1:" + sha256Hex(uuid.NewString())
	email := uuid.NewString() + "@example.invalid"
	u, err := s.ResolveDirectoryUser(ctx, key, email, "Directory Employee")
	require.NoError(t, err)
	require.NoError(t, s.SetUserRoles(ctx, u.ID, []string{"operator"}))
	// Repeated and concurrent JIT logins converge on the immutable identity.
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, e := s.ResolveDirectoryUser(ctx, key, email, "Directory Employee")
			if e != nil {
				failures <- e
				return
			}
			if got.ID != u.ID {
				failures <- fmt.Errorf("identity changed")
			}
		}()
	}
	wg.Wait()
	close(failures)
	for e := range failures {
		require.NoError(t, e)
	}
	renamed := uuid.NewString() + "@example.invalid"
	got, err := s.ResolveDirectoryUser(ctx, key, renamed, "Renamed Employee")
	require.NoError(t, err)
	require.Equal(t, u.ID, got.ID)
	roles, err := s.ListUserRoles(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"operator"}, roles, "independent grants survive rename")
	_, err = s.ResolveDirectoryUser(ctx, "ldap:v1:"+sha256Hex(uuid.NewString()), renamed, "Replacement Person")
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
	legacy, err := s.CreateLocalUser(ctx, CreateLocalUserParams{Email: uuid.NewString() + "@example.invalid", Provider: AuthProviderLDAP})
	require.NoError(t, err)
	_, err = s.ResolveDirectoryUser(ctx, "ldap:v1:"+sha256Hex(uuid.NewString()), legacy.Email, "Do not adopt legacy")
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
	_, err = s.ResolveDirectoryUser(ctx, key, legacy.Email, "Do not merge")
	require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
	require.NoError(t, s.SetUserDisabled(ctx, u.ID, true))
	_, err = s.ResolveDirectoryUser(ctx, key, renamed, "Disabled")
	require.ErrorIs(t, err, ErrInvalidCredentials)
	_, err = s.ResolveDirectoryUser(ctx, "ldap:email", email, "Invalid")
	require.ErrorIs(t, err, ErrInvalidCredentials)
}

func TestDirectoryDifferentSubjectsCannotClaimSameEmailDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	email := uuid.NewString() + "@example.invalid"
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ResolveDirectoryUser(ctx, "ldap:v1:"+sha256Hex(uuid.NewString()), email, "Concurrent Person")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	passed, denied := 0, 0
	for err := range results {
		if err == nil {
			passed++
		} else {
			require.ErrorIs(t, err, ErrRoleSourceReviewRequired)
			denied++
		}
	}
	require.Equal(t, 1, passed)
	require.Equal(t, 1, denied)
}
