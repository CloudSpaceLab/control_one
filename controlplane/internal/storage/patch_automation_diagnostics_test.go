package storage

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAutomationRunStateDenialReasons(t *testing.T) {
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	base := PatchAutomationRun{Status: "waiting", PolicyRevision: 7, NotBefore: now, ExpiresAt: now.Add(time.Minute)}
	for _, test := range []struct {
		name     string
		change   func(*PatchAutomationRun)
		revision int64
		reason   string
	}{
		{"due at exact boundary", func(*PatchAutomationRun) {}, 7, ""},
		{"blocked retry", func(r *PatchAutomationRun) { r.Status = "blocked" }, 7, ""},
		{"cancelled", func(r *PatchAutomationRun) { r.Status = "cancelled" }, 7, "no longer pending"},
		{"expired terminal", func(r *PatchAutomationRun) { r.Status = "expired" }, 7, "no longer pending"},
		{"unexpected state", func(r *PatchAutomationRun) { r.Status = "unrecognized" }, 7, "no longer pending"},
		{"policy changed", func(*PatchAutomationRun) {}, 8, "policy revision changed"},
		{"future by one nanosecond", func(r *PatchAutomationRun) { r.NotBefore = now.Add(time.Nanosecond) }, 7, "not due"},
		{"expires at exact boundary", func(r *PatchAutomationRun) { r.ExpiresAt = now }, 7, "authorization expired"},
		{"expiry before future start", func(r *PatchAutomationRun) { r.ExpiresAt = now; r.NotBefore = now.Add(time.Minute) }, 7, "authorization expired"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := base
			test.change(&r)
			err := validateAutomationRunState(r, test.revision, now)
			if test.reason == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.reason)
			}
		})
	}
}

// This records only the disposable fixture's state, never provider payloads,
// tokens or production data. Cleanup is registered after store cleanup so the
// connection is still usable when an assertion terminates the test.
func retainAutomationFailureDiagnostics(t *testing.T, s *Store, f automationFixture) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var raw []byte
		err := s.db.QueryRowContext(ctx, `SELECT jsonb_build_object('database_time',clock_timestamp(),'run',coalesce((SELECT jsonb_build_object('id',id,'status',status,'policy_revision',policy_revision,'not_before',not_before,'expires_at',expires_at,'checked_at',checked_at,'execution_job_id',execution_job_id) FROM patch_automation_runs WHERE approval_id=$1),'null'::jsonb),'current_policy_revision',(SELECT revision FROM patch_review_operations WHERE tenant_id=$2),'approval_status',(SELECT status FROM patch_approvals WHERE id=$1),'job_count',(SELECT count(*) FROM jobs WHERE tenant_id=$2))`, f.approval, f.tenant).Scan(&raw)
		if err != nil {
			t.Logf("scheduler diagnostics unavailable: %v", err)
			return
		}
		var data map[string]any
		if json.Unmarshal(raw, &data) == nil {
			data["application_time"] = time.Now().UTC()
			raw, _ = json.Marshal(data)
		}
		t.Logf("scheduler_failure_diagnostics=%s", raw)
	})
}
