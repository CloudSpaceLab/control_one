package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/eventbus"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
)

type alertResponse struct {
	ID          string                    `json:"id"`
	TenantID    string                    `json:"tenant_id"`
	RuleID      *string                   `json:"rule_id,omitempty"`
	NodeID      *string                   `json:"node_id,omitempty"`
	Source      string                    `json:"source"`
	Severity    string                    `json:"severity"`
	Title       string                    `json:"title"`
	Summary     *string                   `json:"summary,omitempty"`
	State       string                    `json:"state"`
	DedupKey    *string                   `json:"dedup_key,omitempty"`
	Context     map[string]any            `json:"context"`
	OpenedAt    string                    `json:"opened_at"`
	AckedAt     *string                   `json:"acked_at,omitempty"`
	AckedBy     *string                   `json:"acked_by,omitempty"`
	ResolvedAt  *string                   `json:"resolved_at,omitempty"`
	ResolvedBy  *string                   `json:"resolved_by,omitempty"`
	Disposition *alertDispositionResponse `json:"disposition,omitempty"`
}

type alertDispositionResponse struct {
	Value         string  `json:"value"`
	Reason        string  `json:"reason,omitempty"`
	UpdatedAt     string  `json:"updated_at,omitempty"`
	UpdatedBy     string  `json:"updated_by,omitempty"`
	SuppressUntil *string `json:"suppress_until,omitempty"`
}

func newAlertResponse(a storage.Alert) alertResponse {
	out := alertResponse{
		ID:       a.ID.String(),
		TenantID: a.TenantID.String(),
		Source:   a.Source,
		Severity: a.Severity,
		Title:    a.Title,
		State:    a.State,
		Context:  a.Context,
		OpenedAt: formatTime(a.OpenedAt),
	}
	if out.Context == nil {
		out.Context = map[string]any{}
	}
	if a.RuleID.Valid {
		s := a.RuleID.UUID.String()
		out.RuleID = &s
	}
	if a.NodeID.Valid {
		s := a.NodeID.UUID.String()
		out.NodeID = &s
	}
	if a.Summary.Valid {
		s := a.Summary.String
		out.Summary = &s
	}
	if a.DedupKey.Valid {
		s := a.DedupKey.String
		out.DedupKey = &s
	}
	if a.AckedAt.Valid {
		s := formatTime(a.AckedAt.Time)
		out.AckedAt = &s
	}
	if a.AckedBy.Valid {
		s := a.AckedBy.UUID.String()
		out.AckedBy = &s
	}
	if a.ResolvedAt.Valid {
		s := formatTime(a.ResolvedAt.Time)
		out.ResolvedAt = &s
	}
	if a.ResolvedBy.Valid {
		s := a.ResolvedBy.UUID.String()
		out.ResolvedBy = &s
	}
	if disposition := alertDispositionFromContext(a.Context); disposition != nil {
		out.Disposition = disposition
	}
	return out
}

type createAlertRequest struct {
	TenantID string         `json:"tenant_id"`
	RuleID   *string        `json:"rule_id"`
	NodeID   *string        `json:"node_id"`
	Source   string         `json:"source"`
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	Summary  string         `json:"summary"`
	DedupKey string         `json:"dedup_key"`
	Context  map[string]any `json:"context"`
}

type alertDispositionRequest struct {
	Disposition   string `json:"disposition"`
	Reason        string `json:"reason,omitempty"`
	SuppressUntil string `json:"suppress_until,omitempty"`
}

type alertWorkflowRequest struct {
	AssignedTo string `json:"assigned_to"`
	Note       string `json:"note"`
}

type alertCaseRequest struct {
	CaseID string `json:"case_id,omitempty"`
}

type alertReviewRequest struct {
	Action               string `json:"action"`
	DispositionUpdatedAt string `json:"disposition_updated_at,omitempty"`
}

type alertCaseAttacher interface {
	AttachAlertToAIInvestigation(context.Context, uuid.UUID, uuid.UUID, json.RawMessage) (*storage.AIInvestigation, error)
}

type alertWorkflowUpdater interface {
	UpdateAlertWorkflow(context.Context, uuid.UUID, storage.UpdateAlertWorkflowParams) (*storage.Alert, error)
}

type alertReopener interface {
	ReopenAlert(context.Context, uuid.UUID) error
}

func (s *Server) handleAlertsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		principal, ok := s.authorizePermission(w, r, "alerts.read", roleViewer)
		if !ok {
			return
		}
		s.handleListAlerts(w, r, principal)
	case http.MethodPost:
		principal, ok := s.authorize(w, r, roleOperator)
		if !ok {
			return
		}
		s.handleCreateAlert(w, r, principal)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAlertSubroutes(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/alerts/")
	parts := strings.SplitN(rest, "/", 2)
	id, err := uuid.Parse(parts[0])
	if err != nil {
		http.Error(w, "invalid alert id", http.StatusBadRequest)
		return
	}
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	switch action {
	case "":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorizePermission(w, r, "alerts.read", roleViewer)
		if !ok {
			return
		}
		a, ok := s.requireAlertTenantAccess(w, r, principal, id)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, newAlertResponse(*a))
	case "forensic-review":
		s.handleAlertForensicReview(w, r, id)
	case "ack":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorize(w, r, roleOperator)
		if !ok {
			return
		}
		if _, ok := s.requireAlertTenantAccess(w, r, principal, id, roleOperator, roleAdmin); !ok {
			return
		}
		userID := s.userIDForPrincipalCtx(r.Context(), principal)
		if err := s.store.AckAlert(r.Context(), id, userID); err != nil {
			http.Error(w, fmt.Sprintf("ack failed: %v", err), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "resolve":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorize(w, r, roleOperator)
		if !ok {
			return
		}
		if _, ok := s.requireAlertTenantAccess(w, r, principal, id, roleOperator, roleAdmin); !ok {
			return
		}
		http.Error(w, "Record a disposition and submit it for supervisor approval.", http.StatusConflict)
	case "disposition":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorize(w, r, roleOperator)
		if !ok {
			return
		}
		if _, ok := s.requireAlertTenantAccess(w, r, principal, id, roleOperator, roleAdmin); !ok {
			return
		}
		var req alertDispositionRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
			return
		}
		disposition := strings.ToLower(strings.TrimSpace(req.Disposition))
		if !validAlertDisposition(disposition) {
			http.Error(w, "invalid disposition", http.StatusBadRequest)
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			http.Error(w, "reason is required", http.StatusBadRequest)
			return
		}
		var suppressUntil *time.Time
		if value := strings.TrimSpace(req.SuppressUntil); value != "" {
			parsed, err := time.Parse(time.RFC3339, value)
			if err != nil {
				http.Error(w, "invalid suppress_until", http.StatusBadRequest)
				return
			}
			parsed = parsed.UTC()
			if !parsed.After(time.Now().UTC()) {
				http.Error(w, "suppress_until must be in the future", http.StatusBadRequest)
				return
			}
			suppressUntil = &parsed
		}
		if disposition == "suppressed" && suppressUntil == nil {
			http.Error(w, "suppress_until is required for suppressed disposition", http.StatusBadRequest)
			return
		}
		userID := s.userIDForPrincipalCtx(r.Context(), principal)
		alert, err := s.store.UpdateAlertDisposition(r.Context(), id, storage.UpdateAlertDispositionParams{
			Disposition:   disposition,
			Reason:        reason,
			SuppressUntil: suppressUntil,
			By:            userID,
			At:            time.Now().UTC(),
		})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			if errors.Is(err, storage.ErrAlertReviewConflict) {
				http.Error(w, "Reopen this alert before changing its disposition.", http.StatusConflict)
				return
			}
			http.Error(w, fmt.Sprintf("update disposition failed: %v", err), http.StatusBadRequest)
			return
		}
		s.recordAudit(r.Context(), principal, alert.TenantID, "alert.disposition_updated", "alert", alert.ID.String(), map[string]any{
			"disposition": disposition,
			"reason":      reason,
		})
		writeJSON(w, http.StatusOK, newAlertResponse(*alert))
	case "review":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorize(w, r, roleAdmin)
		if !ok {
			return
		}
		alert, ok := s.requireAlertTenantAccess(w, r, principal, id, roleAdmin)
		if !ok {
			return
		}
		var req alertReviewRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
			return
		}
		action := strings.ToLower(strings.TrimSpace(req.Action))
		userID := s.userIDForPrincipalCtx(r.Context(), principal)
		switch action {
		case "approve_close":
			disposition, ok := alert.Context["disposition"].(map[string]any)
			value, valueOK := disposition["value"].(string)
			reason, reasonOK := disposition["reason"].(string)
			if !ok || !valueOK || !reasonOK || strings.TrimSpace(value) == "" || strings.TrimSpace(reason) == "" {
				http.Error(w, "recorded disposition and evidence reason are required before approval", http.StatusBadRequest)
				return
			}
			author, _ := uuid.Parse(detailsString(disposition, "updated_by", ""))
			if userID == uuid.Nil || author == uuid.Nil || userID == author {
				http.Error(w, "A different signed-in supervisor must approve the analyst disposition.", http.StatusForbidden)
				return
			}
			if alert.State == "resolved" || alert.Context["supervisor_review"] != nil || req.DispositionUpdatedAt != detailsString(disposition, "updated_at", "") {
				http.Error(w, "The alert or disposition changed. Refresh and review the current evidence.", http.StatusConflict)
				return
			}
			if err := s.store.ApproveAlert(r.Context(), id, userID, disposition); err != nil {
				if errors.Is(err, storage.ErrAlertReviewConflict) {
					http.Error(w, err.Error(), http.StatusConflict)
				} else {
					s.logger.Error("approve alert", zap.Error(err))
					http.Error(w, "Could not approve alert.", http.StatusInternalServerError)
				}
				return
			}
			s.recordAudit(r.Context(), principal, alert.TenantID, "alert.review_approved", "alert", alert.ID.String(), map[string]any{"action": action})
		case "reopen":
			if alert.State != "resolved" {
				http.Error(w, "only resolved alerts can be reopened", http.StatusBadRequest)
				return
			}
			reopener, ok := s.store.(alertReopener)
			if !ok {
				http.Error(w, "alert reopen store unavailable", http.StatusServiceUnavailable)
				return
			}
			if err := reopener.ReopenAlert(r.Context(), id); err != nil {
				http.Error(w, fmt.Sprintf("reopen failed: %v", err), http.StatusBadRequest)
				return
			}
			s.recordAudit(r.Context(), principal, alert.TenantID, "alert.review_reopened", "alert", alert.ID.String(), map[string]any{"action": action})
		default:
			http.Error(w, "action must be approve_close or reopen", http.StatusBadRequest)
			return
		}
		updated, err := s.store.GetAlert(r.Context(), id)
		if err != nil {
			http.Error(w, fmt.Sprintf("refresh alert failed: %v", err), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, newAlertResponse(*updated))
	case "case":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorize(w, r, roleInvestigator, roleOperator, roleAdmin)
		if !ok {
			return
		}
		alert, ok := s.requireAlertTenantAccess(w, r, principal, id, roleInvestigator, roleOperator, roleAdmin)
		if !ok {
			return
		}
		s.handleCreateAlertSOCCase(w, r, principal, *alert)
	case "workflow":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		principal, ok := s.authorize(w, r, roleInvestigator, roleOperator, roleAdmin)
		if !ok {
			return
		}
		alert, ok := s.requireAlertTenantAccess(w, r, principal, id, roleInvestigator, roleOperator, roleAdmin)
		if !ok {
			return
		}
		var req alertWorkflowRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.AssignedTo) == "" && strings.TrimSpace(req.Note) == "" {
			http.Error(w, "assigned_to or note is required", http.StatusBadRequest)
			return
		}
		updater, ok := s.store.(alertWorkflowUpdater)
		if !ok {
			http.Error(w, "alert workflow store unavailable", http.StatusServiceUnavailable)
			return
		}
		updated, err := updater.UpdateAlertWorkflow(r.Context(), alert.ID, storage.UpdateAlertWorkflowParams{AssignedTo: req.AssignedTo, Note: req.Note, By: s.userIDForPrincipalCtx(r.Context(), principal), At: time.Now().UTC()})
		if err != nil {
			http.Error(w, "update alert workflow", http.StatusInternalServerError)
			return
		}
		s.recordAudit(r.Context(), principal, alert.TenantID, "alert.workflow_updated", "alert", alert.ID.String(), map[string]any{"assigned_to": req.AssignedTo, "note_added": strings.TrimSpace(req.Note) != ""})
		writeJSON(w, http.StatusOK, newAlertResponse(*updated))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleCreateAlertSOCCase(w http.ResponseWriter, r *http.Request, principal *auth.Principal, alert storage.Alert) {
	backend := s.aiOperatorBackend()
	if backend == nil {
		http.Error(w, "case store unavailable", http.StatusServiceUnavailable)
		return
	}
	evidence, err := json.Marshal(map[string]any{
		"alert_id": alert.ID.String(), "rule_id": alert.RuleID.UUID.String(),
		"correlation_id": alert.Context["correlation_id"], "alert_context": alert.Context,
	})
	if err != nil {
		http.Error(w, "marshal alert evidence", http.StatusInternalServerError)
		return
	}
	var req alertCaseRequest
	if r.Body != nil && r.ContentLength != 0 {
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			http.Error(w, "invalid case payload", http.StatusBadRequest)
			return
		}
	}
	if strings.TrimSpace(req.CaseID) != "" {
		caseID, err := uuid.Parse(strings.TrimSpace(req.CaseID))
		if err != nil {
			http.Error(w, "invalid case_id", http.StatusBadRequest)
			return
		}
		attacher, ok := s.store.(alertCaseAttacher)
		if !ok {
			http.Error(w, "case attachment unavailable", http.StatusServiceUnavailable)
			return
		}
		row, err := attacher.AttachAlertToAIInvestigation(r.Context(), caseID, alert.TenantID, evidence)
		if errors.Is(err, sql.ErrNoRows) || row == nil {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "attach alert evidence to SOC case", http.StatusInternalServerError)
			return
		}
		s.recordAudit(r.Context(), principal, alert.TenantID, "alert.soc_case_attached", "alert", alert.ID.String(), map[string]any{"case_id": row.ID.String(), "correlation_id": alert.Context["correlation_id"]})
		writeJSON(w, http.StatusOK, newSOCCaseResponse(*row))
		return
	}
	nodeID := uuid.Nil
	if alert.NodeID.Valid {
		nodeID = alert.NodeID.UUID
	}
	row, err := backend.CreateAIInvestigation(r.Context(), storage.CreateAIInvestigationParams{
		TenantID: alert.TenantID, NodeID: nodeID, AlertID: uuid.NullUUID{UUID: alert.ID, Valid: true}, TriggerType: "correlation_alert",
		TriggerEventType: firstNonEmptyString(alertContextString(alert.Context, "event_type", "event_type_filter"), "alert"),
		TriggerDedupKey:  "alert:" + alert.ID.String(), Severity: alert.Severity,
		Summary: firstNonEmptyString(alert.Title, alert.Summary.String), Evidence: evidence,
		Status: storage.AIInvestigationStatusOpen,
	})
	if err != nil {
		http.Error(w, "create alert SOC case", http.StatusInternalServerError)
		return
	}
	s.recordAudit(r.Context(), principal, alert.TenantID, "alert.soc_case_opened", "alert", alert.ID.String(), map[string]any{"case_id": row.ID.String(), "correlation_id": alert.Context["correlation_id"]})
	writeJSON(w, http.StatusCreated, newSOCCaseResponse(*row))
}

func alertContextString(context map[string]any, keys ...string) string {
	for _, key := range keys {
		value, ok := context[key]
		if !ok || value == nil {
			continue
		}
		if text := strings.TrimSpace(fmt.Sprint(value)); text != "" && text != "<nil>" {
			return text
		}
	}
	return ""
}

func (s *Server) requireAlertTenantAccess(w http.ResponseWriter, r *http.Request, principal *auth.Principal, id uuid.UUID, roles ...string) (*storage.Alert, bool) {
	a, err := s.store.GetAlert(r.Context(), id)
	if err != nil {
		s.logger.Error("get alert", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return nil, false
	}
	if a == nil {
		http.NotFound(w, r)
		return nil, false
	}
	if !s.requireTenantAccess(w, r, principal, a.TenantID, roles...) {
		return nil, false
	}
	return a, true
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, principal *auth.Principal) {
	if s.store == nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	limit, offset, err := parseLimitOffset(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f := storage.AlertFilter{
		State:     strings.TrimSpace(r.URL.Query().Get("state")),
		Severity:  strings.TrimSpace(r.URL.Query().Get("severity")),
		Search:    strings.TrimSpace(r.URL.Query().Get("q")),
		SortBy:    strings.TrimSpace(r.URL.Query().Get("sort_by")),
		SortOrder: strings.TrimSpace(r.URL.Query().Get("sort_order")),
	}
	if f.SortBy == "" {
		f.SortBy = "opened_at"
	}
	if f.SortOrder == "" {
		f.SortOrder = "desc"
	}
	tenantParam := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantParam != "" {
		tid, err := uuid.Parse(tenantParam)
		if err != nil {
			http.Error(w, "invalid tenant_id", http.StatusBadRequest)
			return
		}
		f.TenantID = tid
		if !s.requireTenantAccess(w, r, principal, tid, roleViewer, roleOperator, roleInvestigator, roleAdmin) {
			return
		}
	} else {
		tenantIDs, err := s.accessibleTenantIDs(
			r.Context(),
			principal,
			roleViewer,
			roleOperator,
			roleInvestigator,
			roleAdmin,
		)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if len(tenantIDs) == 0 {
			writeJSON(w, http.StatusOK, paginatedResponse[alertResponse]{
				Data:       []alertResponse{},
				Pagination: newPaginationMeta(0, limit, offset, 0),
			})
			return
		}
		f.TenantIDs = tenantIDs
	}
	if v := strings.TrimSpace(r.URL.Query().Get("node_id")); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			http.Error(w, "invalid node_id", http.StatusBadRequest)
			return
		}
		f.NodeID = id
	}
	if v := strings.TrimSpace(r.URL.Query().Get("since")); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			http.Error(w, "invalid since", http.StatusBadRequest)
			return
		}
		f.Since = &t
	}
	if v := strings.TrimSpace(r.URL.Query().Get("until")); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			http.Error(w, "invalid until", http.StatusBadRequest)
			return
		}
		f.Until = &t
	}
	alerts, total, err := s.store.ListAlerts(r.Context(), f, limit, offset)
	if err != nil {
		s.logger.Error("list alerts", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	items := make([]alertResponse, 0, len(alerts))
	for _, a := range alerts {
		items = append(items, newAlertResponse(a))
	}
	writeJSON(w, http.StatusOK, paginatedResponse[alertResponse]{Data: items, Pagination: newPaginationMeta(total, limit, offset, len(items))})
}

func (s *Server) handleCreateAlert(w http.ResponseWriter, r *http.Request, principal *auth.Principal) {
	if s.store == nil {
		http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		return
	}
	var req createAlertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}
	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		http.Error(w, "invalid tenant_id", http.StatusBadRequest)
		return
	}
	if !s.requireTenantAccess(w, r, principal, tenantID, roleOperator, roleAdmin) {
		return
	}
	params := storage.CreateAlertParams{
		TenantID: tenantID,
		Source:   req.Source,
		Severity: req.Severity,
		Title:    req.Title,
		Summary:  req.Summary,
		DedupKey: req.DedupKey,
		Context:  req.Context,
	}
	if req.RuleID != nil && strings.TrimSpace(*req.RuleID) != "" {
		id, err := uuid.Parse(*req.RuleID)
		if err != nil {
			http.Error(w, "invalid rule_id", http.StatusBadRequest)
			return
		}
		params.RuleID = &id
	}
	if req.NodeID != nil && strings.TrimSpace(*req.NodeID) != "" {
		id, err := uuid.Parse(*req.NodeID)
		if err != nil {
			http.Error(w, "invalid node_id", http.StatusBadRequest)
			return
		}
		node, err := s.store.GetNode(r.Context(), id)
		if err != nil {
			s.logger.Error("get alert node", zap.Error(err))
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if node == nil || node.TenantID != tenantID {
			http.Error(w, "node does not belong to tenant", http.StatusBadRequest)
			return
		}
		params.NodeID = &id
	}
	for _, key := range []string{"disposition", "disposition_history", "supervisor_review"} {
		delete(params.Context, key)
	}
	alert, err := s.createAlert(r.Context(), params)
	if err != nil {
		if errors.Is(err, storage.ErrAlertDeduped) {
			writeJSON(w, http.StatusOK, newAlertResponse(*alert))
			return
		}
		http.Error(w, fmt.Sprintf("create alert failed: %v", err), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusCreated, newAlertResponse(*alert))

	payload, _ := json.Marshal(map[string]any{
		"alert_id": alert.ID.String(),
		"severity": alert.Severity,
		"source":   alert.Source,
		"title":    alert.Title,
	})
	var nodeFilter *uuid.UUID
	if alert.NodeID.Valid {
		n := alert.NodeID.UUID
		nodeFilter = &n
	}
	s.publishEvent(eventbus.Event{
		Topic:    eventbus.TopicAlertOpened,
		TenantID: tenantID,
		NodeID:   nodeFilter,
		Payload:  payload,
	})
}

func validAlertDisposition(disposition string) bool {
	switch strings.ToLower(strings.TrimSpace(disposition)) {
	case "true_positive", "false_positive", "benign_positive", "accepted_risk", "suppressed", "resolved":
		return true
	default:
		return false
	}
}

func alertDispositionFromContext(contextMap map[string]any) *alertDispositionResponse {
	raw := metadataMap(contextMap["disposition"])
	if len(raw) == 0 {
		return nil
	}
	value := strings.TrimSpace(detailsString(raw, "value", ""))
	if value == "" {
		return nil
	}
	resp := &alertDispositionResponse{
		Value:     value,
		Reason:    strings.TrimSpace(detailsString(raw, "reason", "")),
		UpdatedAt: strings.TrimSpace(detailsString(raw, "updated_at", "")),
		UpdatedBy: strings.TrimSpace(detailsString(raw, "updated_by", "")),
	}
	if suppressUntil := strings.TrimSpace(detailsString(raw, "suppress_until", "")); suppressUntil != "" {
		resp.SuppressUntil = &suppressUntil
	}
	return resp
}

// userIDForPrincipalCtx resolves the user row id for the authenticated principal,
// or uuid.Nil if no user record is linked. Used for audit fields on ack/resolve.
func (s *Server) userIDForPrincipalCtx(ctx context.Context, principal *auth.Principal) uuid.UUID {
	if principal == nil || strings.TrimSpace(principal.Subject) == "" || s.store == nil {
		return uuid.Nil
	}
	if id, err := uuid.Parse(strings.TrimSpace(principal.Subject)); err == nil && id != uuid.Nil {
		if user, err := s.store.GetUser(ctx, id); err == nil && user != nil {
			return user.ID
		}
	}
	user, err := s.store.GetUserByExternalID(ctx, principal.Subject)
	if err != nil || user == nil {
		return uuid.Nil
	}
	return user.ID
}
