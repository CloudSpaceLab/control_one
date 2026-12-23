package storage

import (
	"context"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestForensicRetainedWindowsDeliveryDelayDedicatedPostgres(t *testing.T) {
	s := phase2SnapshotTestStore(t)
	ctx := context.Background()
	tenant, err := s.CreateTenant(ctx, &Tenant{ID: uuid.New(), Name: uuid.NewString()})
	require.NoError(t, err)
	node, err := s.CreateNode(ctx, &Node{ID: uuid.New(), TenantID: tenant.ID, Hostname: uuid.NewString()})
	require.NoError(t, err)
	observed := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	_, err = s.db.ExecContext(ctx, `INSERT INTO telemetry_logs(id, tenant_id, node_id, log_level, log_message, log_source, labels, timestamp, created_at) VALUES ($1,$2,$3,'info','test','Security',$4::jsonb,$5,$6)`, uuid.New(), tenant.ID, node.ID, `{"control_one.windows.timestamp":"fixture"}`, observed, observed.Add(95*time.Second))
	require.NoError(t, err)
	result, err := s.ReadForensicRetainedEvents(ctx, tenant.ID, node.ID, observed.Add(-time.Second), observed.Add(time.Second), false, 100)
	require.NoError(t, err)
	require.Len(t, result.Sources, 1)
	require.Equal(t, 1, result.Sources[0].WindowsDeliveryLagSamples)
	require.NotNil(t, result.Sources[0].MaxWindowsDeliveryLagSeconds)
	require.InDelta(t, 95, *result.Sources[0].MaxWindowsDeliveryLagSeconds, .001)
	empty, err := s.ReadForensicRetainedEvents(ctx, uuid.New(), node.ID, observed.Add(-time.Second), observed.Add(time.Second), false, 100)
	require.NoError(t, err)
	require.Empty(t, empty.Sources)
}
