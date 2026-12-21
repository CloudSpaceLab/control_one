package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// severitySortExpr orders severity by risk rank rather than alphabetically so
// that e.g. "medium" sorts after "high" instead of after "info".
const severitySortExpr = `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END`

type Alert struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	RuleID     uuid.NullUUID
	NodeID     uuid.NullUUID
	Source     string
	Severity   string
	Title      string
	Summary    sql.NullString
	State      string
	DedupKey   sql.NullString
	Context    map[string]any
	OpenedAt   time.Time
	AckedAt    sql.NullTime
	AckedBy    uuid.NullUUID
	ResolvedAt sql.NullTime
	ResolvedBy uuid.NullUUID
}

type CreateAlertParams struct {
	TenantID uuid.UUID
	RuleID   *uuid.UUID
	NodeID   *uuid.UUID
	Source   string
	Severity string
	Title    string
	Summary  string
	DedupKey string
	Context  map[string]any
}

type UpdateAlertDispositionParams struct {
	Disposition   string
	Reason        string
	SuppressUntil *time.Time
	By            uuid.UUID
	At            time.Time
}

type UpdateAlertWorkflowParams struct {
	AssignedTo string
	Note       string
	By         uuid.UUID
	At         time.Time
}

// CreateAlert inserts a new alert. If DedupKey is set and an open alert with
// the same (tenant, dedup_key) exists, ErrAlertDeduped is returned along with
// the existing alert — callers treat this as idempotent.
var ErrAlertDeduped = errors.New("alert deduplicated")
var ErrAlertRenotificationDue = errors.New("alert renotification due")
var ErrAlertReviewConflict = errors.New("alert or disposition changed; refresh before continuing")

func (s *Store) CreateAlert(ctx context.Context, p CreateAlertParams) (*Alert, error) {
	if s.db == nil {
		return nil, errors.New("store database not initialized")
	}
	if p.TenantID == uuid.Nil || strings.TrimSpace(p.Title) == "" {
		return nil, errors.New("tenant_id and title required")
	}
	if p.Severity == "" {
		p.Severity = "medium"
	}
	if p.Source == "" {
		p.Source = "system"
	}
	ctxJSON, err := marshalJSONBMap(p.Context)
	if err != nil {
		return nil, err
	}
	var ruleID, nodeID any
	if p.RuleID != nil && *p.RuleID != uuid.Nil {
		ruleID = *p.RuleID
	}
	if p.NodeID != nil && *p.NodeID != uuid.Nil {
		nodeID = *p.NodeID
	}
	var dedupArg any
	if strings.TrimSpace(p.DedupKey) != "" {
		dedupArg = p.DedupKey
		// Fast-path: return existing open alert if it's already open.
		existing, err := s.findOpenAlertByDedup(ctx, p.TenantID, p.DedupKey)
		if err != nil {
			return nil, err
		}
		if existing != nil {
			return s.updateOpenAlertOccurrence(ctx, existing, p)
		}
		resolved, err := s.findLatestResolvedAlertByDedup(ctx, p.TenantID, p.DedupKey)
		if err != nil {
			return nil, err
		}
		if resolved != nil {
			return s.reopenResolvedAlert(ctx, resolved, p)
		}
	}
	now := s.clock().UTC()
	if p.Context == nil {
		p.Context = map[string]any{}
	}
	p.Context["occurrence_count"] = positiveContextInt(p.Context, "hits", 1)
	p.Context["first_seen_at"] = now.Format(time.RFC3339Nano)
	p.Context["last_seen_at"] = now.Format(time.RFC3339Nano)
	p.Context["last_notification_at"] = now.Format(time.RFC3339Nano)
	ctxJSON, err = marshalJSONBMap(p.Context)
	if err != nil {
		return nil, err
	}
	var summaryArg any
	if strings.TrimSpace(p.Summary) != "" {
		summaryArg = p.Summary
	}

	id := uuid.New()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO alerts (id, tenant_id, rule_id, node_id, source, severity, title, summary, state, dedup_key, context, opened_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'open',$9,$10,$11)
	`, id, p.TenantID, ruleID, nodeID, p.Source, p.Severity, p.Title, summaryArg, dedupArg, ctxJSON, now)
	if err != nil {
		return nil, fmt.Errorf("insert alert: %w", err)
	}
	return s.GetAlert(ctx, id)
}

func (s *Store) reopenResolvedAlert(ctx context.Context, existing *Alert, p CreateAlertParams) (*Alert, error) {
	now := s.clock().UTC()
	merged := reopenedAlertContext(existing.Context, p.Context, now)
	encoded, err := marshalJSONBMap(merged)
	if err != nil {
		return nil, err
	}
	if _, err = s.db.ExecContext(ctx, `
		UPDATE alerts
		   SET state='open', context=$1, severity=$2,
		       title=COALESCE(NULLIF($3,''),title),
		       summary=COALESCE(NULLIF($4,''),summary), resolved_at=NULL, resolved_by=NULL
		 WHERE id=$5
	`, encoded, nonEmptyString(p.Severity, existing.Severity), p.Title, p.Summary, existing.ID); err != nil {
		return nil, fmt.Errorf("reopen resolved alert: %w", err)
	}
	updated, err := s.GetAlert(ctx, existing.ID)
	if err != nil {
		return nil, err
	}
	return updated, ErrAlertRenotificationDue
}

func reopenedAlertContext(existing, incoming map[string]any, now time.Time) map[string]any {
	merged := make(map[string]any, len(existing)+len(incoming)+5)
	for key, value := range existing {
		merged[key] = value
	}
	for key, value := range incoming {
		if key != "contributing_events" {
			merged[key] = value
		}
	}
	merged["contributing_events"] = appendEvidenceTimeline(existing["contributing_events"], incoming["contributing_events"])
	merged["occurrence_count"] = positiveContextInt(existing, "occurrence_count", 1) + positiveContextInt(incoming, "hits", 1)
	stamp := now.UTC().Format(time.RFC3339Nano)
	merged["last_seen_at"] = stamp
	merged["last_notification_at"] = stamp
	merged["notification_state"] = "renotification_due"
	merged["reopened_at"] = stamp
	merged["reopen_count"] = positiveContextInt(existing, "reopen_count", 0) + 1
	delete(merged, "disposition")
	return merged
}

func (s *Store) UpdateOpenAlertOccurrence(ctx context.Context, p CreateAlertParams) (*Alert, error) {
	if strings.TrimSpace(p.DedupKey) == "" {
		return nil, errors.New("dedup_key required")
	}
	existing, err := s.findOpenAlertByDedup(ctx, p.TenantID, p.DedupKey)
	if err != nil || existing == nil {
		return existing, err
	}
	return s.updateOpenAlertOccurrence(ctx, existing, p)
}

func (s *Store) updateOpenAlertOccurrence(ctx context.Context, existing *Alert, p CreateAlertParams) (*Alert, error) {
	now := s.clock().UTC()
	count := positiveContextInt(existing.Context, "occurrence_count", 1) + positiveContextInt(p.Context, "hits", 1)
	firstSeen := firstContextTime(existing.Context, "first_seen_at", existing.OpenedAt)
	lastNotification := firstContextTime(existing.Context, "last_notification_at", existing.OpenedAt)
	merged := existing.Context
	if merged == nil {
		merged = map[string]any{}
	}
	for key, value := range p.Context {
		if key == "contributing_events" {
			continue
		}
		merged[key] = value
	}
	merged["contributing_events"] = appendEvidenceTimeline(merged["contributing_events"], p.Context["contributing_events"])
	merged["occurrence_count"] = count
	merged["first_seen_at"] = firstSeen.Format(time.RFC3339Nano)
	merged["last_seen_at"] = now.Format(time.RFC3339Nano)
	suppression := positiveContextInt(p.Context, "suppression_s", 0)
	notify := suppression <= 0 || now.Sub(lastNotification) >= time.Duration(suppression)*time.Second
	if notify {
		merged["last_notification_at"] = now.Format(time.RFC3339Nano)
		merged["notification_state"] = "renotification_due"
	} else {
		merged["notification_state"] = "suppressed"
	}
	ctxJSON, err := marshalJSONBMap(merged)
	if err != nil {
		return nil, err
	}
	if _, err = s.db.ExecContext(ctx, `UPDATE alerts SET context=coalesce(context,'{}'::jsonb) || ($1::jsonb - ARRAY['disposition','disposition_history','supervisor_review','analyst_notes','assigned_to']), severity=$2, summary=COALESCE(NULLIF($3,''),summary) WHERE id=$4`, ctxJSON, nonEmptyString(p.Severity, existing.Severity), p.Summary, existing.ID); err != nil {
		return nil, fmt.Errorf("update alert occurrence: %w", err)
	}
	updated, err := s.GetAlert(ctx, existing.ID)
	if err != nil {
		return nil, err
	}
	if notify {
		return updated, ErrAlertRenotificationDue
	}
	return updated, ErrAlertDeduped
}

func appendEvidenceTimeline(existing, incoming any) []any {
	timeline := make([]any, 0, len(jsonArray(existing))+len(jsonArray(incoming)))
	seen := map[string]struct{}{}
	appendEvent := func(event any) {
		identity := evidenceRecordIdentity(event)
		if identity != "" {
			if _, exists := seen[identity]; exists {
				return
			}
			seen[identity] = struct{}{}
		}
		timeline = append(timeline, event)
	}
	for _, event := range jsonArray(existing) {
		appendEvent(event)
	}
	for _, event := range jsonArray(incoming) {
		appendEvent(event)
	}
	if len(timeline) > 50 {
		timeline = timeline[len(timeline)-50:]
	}
	return timeline
}

// evidenceRecordIdentity returns an identity only when it is safe to dedupe.
// Native event IDs such as Windows Event ID 4625 are type IDs, not occurrence
// IDs. Windows record IDs are scoped to a machine/log, so include node, channel,
// record ID and event timestamp before treating evidence as a replay.
func evidenceRecordIdentity(event any) string {
	values, ok := event.(map[string]any)
	if !ok {
		return ""
	}
	recordID := strings.TrimSpace(fmt.Sprint(values["source_record_id"]))
	if recordID == "" || recordID == "<nil>" {
		return ""
	}
	nodeID := strings.TrimSpace(fmt.Sprint(values["node_id"]))
	if nodeID == "" || nodeID == "<nil>" {
		return ""
	}
	channel := strings.TrimSpace(fmt.Sprint(values["source_channel"]))
	if channel == "" || channel == "<nil>" {
		channel = strings.TrimSpace(fmt.Sprint(values["source"]))
	}
	if channel == "" || channel == "<nil>" {
		return ""
	}
	timestamp := strings.TrimSpace(fmt.Sprint(values["timestamp"]))
	if timestamp == "" || timestamp == "<nil>" {
		return ""
	}
	return "native-record:" + nodeID + ":" + channel + ":" + recordID + ":" + timestamp
}

func jsonArray(value any) []any {
	switch values := value.(type) {
	case []any:
		return append([]any{}, values...)
	case []map[string]any:
		out := make([]any, 0, len(values))
		for _, item := range values {
			out = append(out, item)
		}
		return out
	default:
		return []any{}
	}
}

func positiveContextInt(values map[string]any, key string, fallback int) int {
	if values == nil {
		return fallback
	}
	switch value := values[key].(type) {
	case int:
		if value > 0 {
			return value
		}
	case int64:
		if value > 0 {
			return int(value)
		}
	case float64:
		if value > 0 {
			return int(value)
		}
	case json.Number:
		if parsed, err := value.Int64(); err == nil && parsed > 0 {
			return int(parsed)
		}
	}
	return fallback
}

func firstContextTime(values map[string]any, key string, fallback time.Time) time.Time {
	if values != nil {
		if raw, ok := values[key].(string); ok {
			if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				return parsed
			}
		}
	}
	return fallback.UTC()
}

func (s *Store) findOpenAlertByDedup(ctx context.Context, tenant uuid.UUID, key string) (*Alert, error) {
	row := s.db.QueryRowContext(ctx, alertSelectSQL+` WHERE tenant_id = $1 AND dedup_key = $2 AND state = 'open' LIMIT 1`, tenant, key)
	return scanAlert(row)
}

func (s *Store) findLatestResolvedAlertByDedup(ctx context.Context, tenant uuid.UUID, key string) (*Alert, error) {
	row := s.db.QueryRowContext(ctx, alertSelectSQL+` WHERE tenant_id = $1 AND dedup_key = $2 AND state = 'resolved' ORDER BY resolved_at DESC NULLS LAST LIMIT 1`, tenant, key)
	return scanAlert(row)
}

func (s *Store) GetAlert(ctx context.Context, id uuid.UUID) (*Alert, error) {
	if s.db == nil {
		return nil, errors.New("store database not initialized")
	}
	row := s.db.QueryRowContext(ctx, alertSelectSQL+` WHERE id = $1`, id)
	return scanAlert(row)
}

type AlertFilter struct {
	TenantID          uuid.UUID
	TenantIDs         []uuid.UUID
	NodeID            uuid.UUID
	IncludeUnresolved bool
	State             string
	Severity          string
	Since             *time.Time
	Until             *time.Time
	Search            string
	SortBy            string
	SortOrder         string
}

func (s *Store) ListAlerts(ctx context.Context, f AlertFilter, limit, offset int) ([]Alert, int, error) {
	if s.db == nil {
		return nil, 0, errors.New("store database not initialized")
	}
	where := []string{"1=1"}
	args := []any{}
	idx := 1
	if f.TenantID != uuid.Nil {
		where = append(where, fmt.Sprintf("tenant_id = $%d", idx))
		args = append(args, f.TenantID)
		idx++
	} else if len(f.TenantIDs) > 0 {
		tenantIDs := make([]string, 0, len(f.TenantIDs))
		for _, tenantID := range f.TenantIDs {
			if tenantID != uuid.Nil {
				tenantIDs = append(tenantIDs, tenantID.String())
			}
		}
		if len(tenantIDs) == 0 {
			return []Alert{}, 0, nil
		}
		where = append(where, fmt.Sprintf("tenant_id = ANY($%d::uuid[])", idx))
		args = append(args, pq.Array(tenantIDs))
		idx++
	}
	if f.NodeID != uuid.Nil {
		where = append(where, fmt.Sprintf(`(node_id = $%d OR context @> jsonb_build_object('contributing_events', jsonb_build_array(jsonb_build_object('node_id', $%d::text))))`, idx, idx))
		args = append(args, f.NodeID)
		idx++
	}
	if strings.TrimSpace(f.State) != "" {
		where = append(where, fmt.Sprintf("state = $%d", idx))
		args = append(args, f.State)
		idx++
	}
	if strings.TrimSpace(f.Severity) != "" {
		where = append(where, fmt.Sprintf("severity = $%d", idx))
		args = append(args, f.Severity)
		idx++
	}
	if f.Since != nil {
		if f.IncludeUnresolved {
			where = append(where, fmt.Sprintf("(opened_at >= $%d OR state IN ('open', 'acked'))", idx))
		} else {
			where = append(where, fmt.Sprintf("opened_at >= $%d", idx))
		}
		args = append(args, *f.Since)
		idx++
	}
	if f.Until != nil {
		where = append(where, fmt.Sprintf("opened_at <= $%d", idx))
		args = append(args, *f.Until)
		idx++
	}
	if search := strings.TrimSpace(f.Search); search != "" {
		pattern := "%" + strings.ToLower(search) + "%"
		where = append(where, fmt.Sprintf("(LOWER(title) LIKE $%d OR LOWER(source) LIKE $%d OR LOWER(COALESCE(summary, '')) LIKE $%d)", idx, idx, idx))
		args = append(args, pattern)
		idx++
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 50
	}
	sortCol := "opened_at"
	switch strings.ToLower(strings.TrimSpace(f.SortBy)) {
	case "title":
		sortCol = "title"
	case "source":
		sortCol = "source"
	case "severity":
		sortCol = severitySortExpr
	case "state":
		sortCol = "state"
	case "opened_at":
		sortCol = "opened_at"
	case "last_seen_at":
		// Activity timestamps are written in UTC RFC3339Nano. Pad the
		// fractional seconds for chronological ordering without casting
		// untrusted or legacy JSON values to a PostgreSQL timestamp.
		sortCol = `CASE WHEN context->>'last_seen_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?Z$'
            THEN left(context->>'last_seen_at', 19) || '.' ||
                rpad(split_part(trim(trailing 'Z' from context->>'last_seen_at'), '.', 2), 9, '0')
            ELSE to_char(opened_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '000'
            END`
	}
	order := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.SortOrder), "asc") {
		order = "ASC"
	}
	args = append(args, limit, offset)
	orderBy := fmt.Sprintf(`%s %s`, sortCol, order)
	if strings.EqualFold(strings.TrimSpace(f.SortBy), "last_seen_at") {
		orderBy += ", opened_at DESC, id DESC"
	}
	if f.IncludeUnresolved {
		orderBy = `CASE WHEN state IN ('open', 'acked') THEN 0 ELSE 1 END, ` + orderBy
	}
	q := alertSelectSQL + ` WHERE ` + whereSQL + fmt.Sprintf(` ORDER BY %s LIMIT $%d OFFSET $%d`, orderBy, idx, idx+1)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *a)
	}
	return out, total, rows.Err()
}

func (s *Store) AckAlert(ctx context.Context, id uuid.UUID, by uuid.UUID) error {
	if s.db == nil {
		return errors.New("store database not initialized")
	}
	var byArg any
	if by != uuid.Nil {
		byArg = by
	}
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET state = 'acked', acked_at = NOW(), acked_by = $1 WHERE id = $2 AND state = 'open'`, byArg, id)
	return err
}

func (s *Store) ApproveAlert(ctx context.Context, id, by uuid.UUID, disposition map[string]any) error {
	if s.db == nil {
		return errors.New("store database not initialized")
	}
	expected, err := json.Marshal(disposition)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `
        UPDATE alerts SET state = CASE WHEN $3::jsonb->>'value' = 'true_positive' THEN state ELSE 'resolved' END,
           resolved_at = CASE WHEN $3::jsonb->>'value' = 'true_positive' THEN NULL ELSE NOW() END,
           resolved_by = CASE WHEN $3::jsonb->>'value' = 'true_positive' THEN NULL ELSE $2::uuid END,
           context = jsonb_set(context, '{supervisor_review}',
               jsonb_build_object('approved_by', $2::uuid, 'approved_at', NOW()))
         WHERE id = $1 AND state IN ('open','acked')
           AND context->'disposition' = $3::jsonb
           AND NOT (coalesce(context, '{}'::jsonb) ? 'supervisor_review')
           AND nullif(context->'disposition'->>'updated_by', '') IS NOT NULL
           AND context->'disposition'->>'updated_by' <> ($2::uuid)::text
    `, id, by, expected)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return ErrAlertReviewConflict
	}
	return err
}

func (s *Store) ReopenAlert(ctx context.Context, id uuid.UUID) error {
	if s.db == nil {
		return errors.New("store database not initialized")
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE alerts
		   SET state = CASE WHEN acked_at IS NULL THEN 'open' ELSE 'acked' END,
		       resolved_at = NULL,
		       resolved_by = NULL,
           context = CASE WHEN jsonb_typeof(context->'supervisor_review') = 'object'
             THEN jsonb_set(context - ARRAY['disposition','supervisor_review'], '{supervisor_review_history}',
               CASE WHEN jsonb_typeof(context->'supervisor_review_history') = 'array'
                 THEN context->'supervisor_review_history' ELSE '[]'::jsonb END || jsonb_build_array(context->'supervisor_review'))
             ELSE context - ARRAY['disposition','supervisor_review'] END
		 WHERE id = $1 AND state = 'resolved'
	`, id)
	return err
}

func (s *Store) UpdateAlertDisposition(ctx context.Context, id uuid.UUID, p UpdateAlertDispositionParams) (*Alert, error) {
	if s.db == nil {
		return nil, errors.New("store database not initialized")
	}
	disposition := strings.ToLower(strings.TrimSpace(p.Disposition))
	if disposition == "" {
		return nil, errors.New("disposition is required")
	}
	at := p.At.UTC()
	if at.IsZero() {
		at = s.clock().UTC()
	}
	entry := map[string]any{
		"value":      disposition,
		"updated_at": at.Format(time.RFC3339Nano),
	}
	if reason := strings.TrimSpace(p.Reason); reason != "" {
		entry["reason"] = reason
	}
	if p.By != uuid.Nil {
		entry["updated_by"] = p.By.String()
	}
	if p.SuppressUntil != nil && !p.SuppressUntil.IsZero() {
		entry["suppress_until"] = p.SuppressUntil.UTC().Format(time.RFC3339)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	result, err := s.db.ExecContext(ctx, `
        UPDATE alerts
           SET context = jsonb_set(
               jsonb_set(CASE WHEN jsonb_typeof(context->'supervisor_review') = 'object'
                 THEN jsonb_set(coalesce(context, '{}'::jsonb) - 'supervisor_review', '{supervisor_review_history}',
                   CASE WHEN jsonb_typeof(context->'supervisor_review_history') = 'array'
                     THEN context->'supervisor_review_history' ELSE '[]'::jsonb END || jsonb_build_array(context->'supervisor_review'))
                 ELSE coalesce(context, '{}'::jsonb) - 'supervisor_review' END, '{disposition}', $1::jsonb),
               '{disposition_history}',
               CASE WHEN jsonb_typeof(context->'disposition_history') = 'array'
                    THEN context->'disposition_history' ELSE '[]'::jsonb END || jsonb_build_array($1::jsonb))
         WHERE id = $2 AND state IN ('open','acked')
    `, encoded, id)
	if err != nil {
		return nil, fmt.Errorf("update alert disposition: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, ErrAlertReviewConflict
	}
	return s.GetAlert(ctx, id)
}

func (s *Store) UpdateAlertWorkflow(ctx context.Context, id uuid.UUID, p UpdateAlertWorkflowParams) (*Alert, error) {
	alert, err := s.GetAlert(ctx, id)
	if err != nil || alert == nil {
		return alert, err
	}
	values := map[string]any{}
	if assigned := strings.TrimSpace(p.AssignedTo); assigned != "" {
		values["assigned_to"] = assigned
	}
	if note := strings.TrimSpace(p.Note); note != "" {
		at := p.At.UTC()
		if at.IsZero() {
			at = s.clock().UTC()
		}
		entry := map[string]any{"note": note, "created_at": at.Format(time.RFC3339Nano)}
		if p.By != uuid.Nil {
			entry["created_by"] = p.By.String()
		}
		values["analyst_notes"] = appendJSONHistory(alert.Context["analyst_notes"], entry)
	}
	encoded, err := marshalJSONBMap(values)
	if err != nil {
		return nil, err
	}
	if _, err = s.db.ExecContext(ctx, `UPDATE alerts SET context=coalesce(context,'{}'::jsonb) || $1::jsonb WHERE id=$2`, encoded, id); err != nil {
		return nil, fmt.Errorf("update alert workflow: %w", err)
	}
	return s.GetAlert(ctx, id)
}

func appendJSONHistory(existing any, entry map[string]any) []any {
	history := []any{}
	switch values := existing.(type) {
	case []any:
		history = append(history, values...)
	case []map[string]any:
		for _, value := range values {
			history = append(history, value)
		}
	}
	history = append(history, entry)
	if len(history) > 20 {
		history = history[len(history)-20:]
	}
	return history
}

func nonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

const alertSelectSQL = `
	SELECT id, tenant_id, rule_id, node_id, source, severity, title, summary, state, dedup_key,
		context, opened_at, acked_at, acked_by, resolved_at, resolved_by
	FROM alerts
`

func scanAlert(sc scanner) (*Alert, error) {
	var a Alert
	var ctxRaw []byte
	if err := sc.Scan(
		&a.ID, &a.TenantID, &a.RuleID, &a.NodeID, &a.Source, &a.Severity, &a.Title, &a.Summary,
		&a.State, &a.DedupKey, &ctxRaw, &a.OpenedAt, &a.AckedAt, &a.AckedBy, &a.ResolvedAt, &a.ResolvedBy,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	m, err := decodeJSONBMap(ctxRaw)
	if err != nil {
		return nil, err
	}
	a.Context = m
	return &a, nil
}
