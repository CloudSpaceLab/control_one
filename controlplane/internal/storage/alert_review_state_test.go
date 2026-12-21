package storage

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/config"
)

// Requires a dedicated disposable database with migrations already applied.
func TestAlertReviewKeepsTruePositiveActive(t *testing.T) {
	url := os.Getenv("PATCH_SECURITY_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set PATCH_SECURITY_TEST_DATABASE_URL to a dedicated disposable database")
	}
	ctx := context.Background()
	s, err := New(zap.NewNop(), config.DatabaseConfig{URL: url}, Options{})
	require.NoError(t, err)
	defer s.Close()
	var dbName string
	require.NoError(t, s.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&dbName))
	require.True(t, strings.HasPrefix(dbName, "controlone_patch_security_test_"))
	var supervisor uuid.UUID
	require.NoError(t, s.db.QueryRowContext(ctx, "SELECT id FROM users LIMIT 1").Scan(&supervisor))
	tenant, err := s.CreateTenant(ctx, &Tenant{ID: uuid.New(), Name: "alert-review-" + uuid.NewString()})
	require.NoError(t, err)
	defer s.db.ExecContext(ctx, "DELETE FROM tenants WHERE id=$1", tenant.ID)
	alert, err := s.CreateAlert(ctx, CreateAlertParams{TenantID: tenant.ID, Title: "Approval state test"})
	require.NoError(t, err)
	author := uuid.New()
	alert, err = s.UpdateAlertDisposition(ctx, alert.ID, UpdateAlertDispositionParams{Disposition: "true_positive", Reason: "Follow up in the case", By: author})
	require.NoError(t, err)
	disposition := alert.Context["disposition"].(map[string]any)
	require.ErrorIs(t, s.ApproveAlert(ctx, alert.ID, author, disposition), ErrAlertReviewConflict)
	require.NoError(t, s.ApproveAlert(ctx, alert.ID, supervisor, disposition))
	alert, err = s.GetAlert(ctx, alert.ID)
	require.NoError(t, err)
	require.Equal(t, "open", alert.State)
	require.False(t, alert.ResolvedAt.Valid)
	require.NotNil(t, alert.Context["supervisor_review"])
	require.ErrorIs(t, s.ApproveAlert(ctx, alert.ID, supervisor, disposition), ErrAlertReviewConflict)
	alert, err = s.UpdateAlertDisposition(ctx, alert.ID, UpdateAlertDispositionParams{Disposition: "false_positive", Reason: "Updated conclusion", By: author})
	require.NoError(t, err)
	require.Nil(t, alert.Context["supervisor_review"])
	require.Len(t, alert.Context["supervisor_review_history"], 1)
	require.ErrorIs(t, s.ApproveAlert(ctx, alert.ID, supervisor, disposition), ErrAlertReviewConflict)
	require.NoError(t, s.ApproveAlert(ctx, alert.ID, supervisor, alert.Context["disposition"].(map[string]any)))
	alert, err = s.GetAlert(ctx, alert.ID)
	require.NoError(t, err)
	require.Equal(t, "resolved", alert.State)
	require.True(t, alert.ResolvedAt.Valid)
	require.NoError(t, s.ReopenAlert(ctx, alert.ID))
	alert, err = s.GetAlert(ctx, alert.ID)
	require.NoError(t, err)
	require.Equal(t, "open", alert.State)
	require.Len(t, alert.Context["supervisor_review_history"], 2)
}
