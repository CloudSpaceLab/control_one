package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

type ForensicRetainedSource struct {
	Source                       string    `json:"source"`
	Count                        int       `json:"retained_count"`
	Earliest                     time.Time `json:"earliest"`
	Latest                       time.Time `json:"latest"`
	MaxWindowsDeliveryLagSeconds *float64  `json:"max_windows_delivery_lag_seconds,omitempty"`
	WindowsDeliveryLagSamples    int       `json:"windows_delivery_lag_samples,omitempty"`
}

type ForensicRetainedEvent struct {
	ID              string            `json:"id"`
	Source          string            `json:"source"`
	ObservedAt      time.Time         `json:"observed_at"`
	Summary         string            `json:"summary"`
	Windows         map[string]string `json:"windows"`
	MessageRetained *bool             `json:"message_retained"`
	Origin          map[string]string `json:"origin,omitempty"`
}

type ForensicRetainedEvents struct {
	Sources  []ForensicRetainedSource `json:"sources"`
	Included []ForensicRetainedEvent  `json:"included"`
}

// ReadForensicRetainedEvents collects bounds and newest evidence from the same
// statement snapshot. Counts describe the complete selected time window.
func (s *Store) ReadForensicRetainedEvents(ctx context.Context, tenant, node uuid.UUID, start, end time.Time, security bool, limit int) (ForensicRetainedEvents, error) {
	if tenant == uuid.Nil || node == uuid.Nil {
		return ForensicRetainedEvents{}, fmt.Errorf("retained evidence requires tenant and node scope")
	}
	rows := `
  SELECT id, COALESCE(NULLIF(BTRIM(log_source), ''), 'Unspecified source') AS source,
         timestamp AS observed_at, LEFT(log_message, 2001) AS summary,
         CASE WHEN labels ? 'control_one.windows.event_id' AND labels ? 'control_one.windows.record_id' THEN jsonb_strip_nulls(jsonb_build_object(
           'event_id', labels->>'control_one.windows.event_id', 'record_id', labels->>'control_one.windows.record_id',
           'provider', labels->>'control_one.windows.provider', 'channel', labels->>'control_one.windows.channel',
           'computer', labels->>'control_one.windows.computer', 'timestamp', labels->>'control_one.windows.timestamp'
         )) END AS windows,
         CASE labels->>'control_one.raw_message_retained' WHEN 'true' THEN TRUE WHEN 'false' THEN FALSE END AS message_retained,
         CASE WHEN labels ? 'control_one.windows.timestamp' AND created_at >= timestamp
           THEN EXTRACT(EPOCH FROM (created_at - timestamp))::double precision END AS delivery_lag_seconds
  FROM telemetry_logs WHERE tenant_id = $1 AND node_id = $2 AND timestamp BETWEEN $3 AND $4`
	if security {
		rows = `
   SELECT id, COALESCE(NULLIF(BTRIM(source), ''), 'Unspecified source') AS source,
          fired_at AS observed_at, event_type || ' (' || severity || ')' AS summary,
          jsonb_strip_nulls(jsonb_build_object('ip', details->>'src_ip', 'direction', details->>'direction')) AS origin,
          NULL::double precision AS delivery_lag_seconds
   FROM security_events WHERE tenant_id = $1 AND node_id = $2 AND fired_at BETWEEN $3 AND $4`
	}
	query := `WITH retained AS NOT MATERIALIZED (` + rows + `),
  sources AS (
   SELECT source, COUNT(*) AS retained_count, MIN(observed_at) AS earliest, MAX(observed_at) AS latest,
          MAX(delivery_lag_seconds) AS max_windows_delivery_lag_seconds, COUNT(delivery_lag_seconds) AS windows_delivery_lag_samples
   FROM retained GROUP BY source
  ),
  included AS (
   SELECT * FROM retained ORDER BY observed_at DESC, id LIMIT $5
  )
  SELECT jsonb_build_object(
   'sources', (SELECT jsonb_agg(sources ORDER BY source) FROM sources),
   'included', (SELECT jsonb_agg(included ORDER BY observed_at DESC, id) FROM included)
  )`
	var raw []byte
	if err := s.db.QueryRowContext(ctx, query, tenant, node, start, end, limit).Scan(&raw); err != nil {
		return ForensicRetainedEvents{}, err
	}
	var result ForensicRetainedEvents
	err := json.Unmarshal(raw, &result)
	return result, err
}
