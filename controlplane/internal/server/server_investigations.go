package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/doris"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
)

type serverInvestigationStorage interface {
	ListServerInvestigations(context.Context, uuid.UUID, uuid.UUID) ([]storage.ServerInvestigationRecord, error)
	GetServerInvestigation(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (storage.ServerInvestigationRecord, error)
	SaveServerInvestigation(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, storage.ServerInvestigationRecord) (int, error)
}

type serverEvidence struct {
	ID               string                `json:"id"`
	Source           string                `json:"source"`
	ObservedAt       time.Time             `json:"observed_at"`
	Summary          string                `json:"summary"`
	Windows          map[string]string     `json:"windows,omitempty"`
	MessageRetained  *bool                 `json:"message_retained,omitempty"`
	ExcerptTruncated bool                  `json:"excerpt_truncated,omitempty"`
	Socket           *serverEvidenceSocket `json:"socket,omitempty"`
	Origin           map[string]string     `json:"origin,omitempty"`
}

type serverEvidenceSocket struct {
	Process        string `json:"process"`
	PID            int    `json:"pid,omitempty"`
	Path           string `json:"path,omitempty"`
	LocalAddress   string `json:"local_address,omitempty"`
	Port           int    `json:"port"`
	Classification string `json:"classification,omitempty"`
}

type serverEvidenceCoverage struct {
	Source   string     `json:"source"`
	State    string     `json:"state"`
	Note     string     `json:"note"`
	Retained *int       `json:"retained,omitempty"`
	Included *int       `json:"included,omitempty"`
	Earliest *time.Time `json:"earliest,omitempty"`
	Latest   *time.Time `json:"latest,omitempty"`
}

type serverCollectorGap struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"backoff_reason,omitempty"`
}

type serverInvestigation struct {
	Title                   string                         `json:"title,omitempty"`
	ID                      uuid.UUID                      `json:"id"`
	Server                  string                         `json:"server"`
	OS                      string                         `json:"os"`
	NodeID                  uuid.UUID                      `json:"node_id"`
	Start                   time.Time                      `json:"start"`
	End                     time.Time                      `json:"end"`
	CapturedAt              time.Time                      `json:"captured_at"`
	Analyst                 uuid.UUID                      `json:"analyst"`
	State                   string                         `json:"state"`
	Timeline                []serverEvidence               `json:"timeline"`
	Inventory               []serverEvidence               `json:"inventory"`
	Coverage                []serverEvidenceCoverage       `json:"coverage"`
	CollectorGaps           []serverCollectorGap           `json:"collector_gaps,omitempty"`
	CollectorStateAvailable bool                           `json:"collector_state_available,omitempty"`
	LastAgentHeartbeat      *time.Time                     `json:"last_agent_heartbeat,omitempty"`
	Findings                string                         `json:"findings,omitempty"`
	Assessment              *serverInvestigationAssessment `json:"assessment,omitempty"`
	EvidenceIDs             []string                       `json:"evidence_ids,omitempty"`
	Reviews                 []serverInvestigationReview    `json:"reviews,omitempty"`
}

type serverInvestigationReview struct {
	Reviewer uuid.UUID `json:"reviewer"`
	Action   string    `json:"action"`
	Note     string    `json:"note,omitempty"`
	At       time.Time `json:"at"`
	Revision int       `json:"reviewed_revision"`
}

type serverInvestigationInput struct {
	Title       string                         `json:"title,omitempty"`
	Start       time.Time                      `json:"start"`
	End         time.Time                      `json:"end"`
	Action      string                         `json:"action"`
	Revision    int                            `json:"revision"`
	Findings    string                         `json:"findings"`
	Assessment  *serverInvestigationAssessment `json:"assessment,omitempty"`
	EvidenceIDs []string                       `json:"evidence_ids"`
	Note        string                         `json:"note"`
}

type serverInvestigationAssessment struct {
	Disposition string `json:"disposition"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Impact      string `json:"impact"`
	NextAction  string `json:"next_action"`
}

func (a serverInvestigationAssessment) validate(findings string, evidenceIDs []string) string {
	if !slices.Contains([]string{"undetermined", "benign", "suspicious", "confirmed_incident"}, a.Disposition) ||
		!slices.Contains([]string{"undetermined", "informational", "low", "medium", "high", "critical"}, a.Severity) ||
		!slices.Contains([]string{"undetermined", "low", "medium", "high"}, a.Confidence) {
		return "Select a supported disposition, severity, and confidence."
	}
	if len([]rune(a.Impact)) > 2000 || len([]rune(a.NextAction)) > 2000 {
		return "Impact and next action must each be at most 2,000 characters."
	}
	if (a.Disposition != "undetermined" || a.Severity != "undetermined" || a.Confidence != "undetermined" || a.Impact != "") &&
		(findings == "" || len(evidenceIDs) == 0) {
		return "Add cited findings before recording a disposition, rating, or impact."
	}
	return ""
}

func validInvestigationWindow(start, end, now time.Time) bool {
	return !start.IsZero() && end.After(start) && !end.After(now) && end.Sub(start) <= 31*24*time.Hour
}

func investigationCoverage(source string, shown, total int, err error) serverEvidenceCoverage {
	item := serverEvidenceCoverage{Source: source, Included: &shown}
	switch {
	case err != nil:
		item.State = "Data unavailable"
		item.Note = "The source query failed at capture time."
	case total == 0:
		item.State = "No matching activity found"
		item.Note = "No retained events matched the selected window."
	default:
		item.State = "Observed"
	}
	if err == nil {
		item.Retained = &total
	}
	return item
}

type forensicRetentionReader interface {
	ReadForensicRetainedEvents(context.Context, uuid.UUID, uuid.UUID, time.Time, time.Time, bool, int) (storage.ForensicRetainedEvents, error)
}

func (s *Server) collectServerEvidence(ctx context.Context, node *storage.Node, report *serverInvestigation) {
	const limit = 100
	report.Timeline = []serverEvidence{}
	report.Inventory = []serverEvidence{}
	report.CollectorGaps, report.CollectorStateAvailable = forensicCollectorGaps(node.Labels)
	report.LastAgentHeartbeat = node.LastSeenAt
	for _, family := range []struct {
		label    string
		security bool
	}{{"Security events", true}, {"Telemetry logs", false}} {
		var retained storage.ForensicRetainedEvents
		var err error
		if reader, ok := s.store.(forensicRetentionReader); ok {
			retained, err = reader.ReadForensicRetainedEvents(ctx, node.TenantID, node.ID, report.Start, report.End, family.security, limit)
		} else {
			err = errors.New("retained evidence unavailable")
		}
		var lookup localGeoLookup
		if s.ipIntel != nil {
			lookup = s.ipIntel.LookupGeoLocal
		}
		report.addRetainedEvidenceWithGeo(ctx, family.label, retained, err, lookup)
	}
	connections, source, connectionErr := s.listAnalyticsConnectionsForNode(ctx, node.TenantID.String(), node.ID.String(), report.Start, report.End, limit, false, false)
	report.addConnectionEvidence(connections, source, connectionErr)
	zero := 0
	report.Coverage = append(report.Coverage, serverEvidenceCoverage{
		Source: "Other host artifacts", State: "Source not checked", Included: &zero,
		Note: "Disk, memory and other host artifacts were outside the collection scope.",
	})
	services, serviceErr := s.store.ListNodeServicesForNode(ctx, node.ID)
	if serviceErr == nil {
		for _, service := range services {
			if service.TenantID == node.TenantID {
				report.Inventory = append(report.Inventory, serverEvidence{
					ID: service.ID.String(), Source: "Listening socket inventory", ObservedAt: service.ObservedAt,
					Summary: fmt.Sprintf("%s (%s), port %d", service.Process, service.ServiceKind, service.Port),
					Socket:  &serverEvidenceSocket{service.Process, service.PID, service.BinaryPath, service.ListenAddr, service.Port, service.ServiceKind},
				})
			}
		}
	}
	sortServerEvidence(report.Inventory)
	total := len(report.Inventory)
	inventory := investigationCoverage("Current service inventory", min(total, limit), total, serviceErr)
	if total > 0 {
		inventory.Earliest = &report.Inventory[total-1].ObservedAt
		inventory.Latest = &report.Inventory[0].ObservedAt
		inventory.Note = "Most recent inventory snapshot. These observations may fall outside the investigation window."
	} else if serviceErr == nil {
		inventory.State = "Data unavailable"
		inventory.Note = "No current service inventory records were available."
	}
	report.Inventory = report.Inventory[:min(total, limit)]
	report.Coverage = append(report.Coverage, inventory)
	report.Coverage = append(report.Coverage, s.forensicLogQueueCoverage(ctx, node, report.CapturedAt))
	sortServerEvidence(report.Timeline)
}

// forensicLogQueueCoverage uses the existing tenant-scoped agent heartbeat
// state. It is a capture-time snapshot, not a measure of historical backlog.
func (s *Server) forensicLogQueueCoverage(ctx context.Context, node *storage.Node, captured time.Time) serverEvidenceCoverage {
	item := serverEvidenceCoverage{Source: "Agent log delivery queue", State: "Data unavailable", Note: "The agent did not provide a current durable log queue measurement. This does not establish whether records are waiting in Windows logs or memory."}
	reader, ok := s.store.(contentPackSourceRuntimeStateSearchStore)
	if !ok || node == nil || node.ID == uuid.Nil || node.TenantID == uuid.Nil {
		return item
	}
	id := "node:" + node.ID.String() + "/control_one.agent_spool"
	rows, _, err := reader.ListContentPackSourceRuntimeStatesFiltered(ctx, node.TenantID, storage.ContentPackSourceRuntimeStateFilter{Query: id}, 10, 0)
	if err != nil {
		return item
	}
	for _, row := range rows {
		state := row.State
		if row.TenantID != node.TenantID || state.SourceInstanceID != id || state.NodeID != node.ID.String() || state.SourceID != "control_one.agent_spool" || state.LastHealthAt == nil {
			continue
		}
		batches, err := strconv.ParseInt(state.Labels["log_spool_records"], 10, 64)
		capacity, capErr := strconv.ParseInt(state.Labels["log_spool_max_bytes"], 10, 64)
		if err != nil || capErr != nil || batches < 0 || capacity <= 0 {
			return item
		}
		at := state.LastHealthAt.UTC()
		if captured.IsZero() {
			captured = time.Now().UTC()
		}
		age := captured.Sub(at)
		if age < -time.Minute || age > 5*time.Minute {
			item.Note = fmt.Sprintf("The last agent queue measurement was reported at %s and is too old or clock-skewed to establish the current queue. Windows log and memory backlog are not measured.", at.Format("2006-01-02 15:04:05 UTC"))
			return item
		}
		item.State = "Observed"
		item.Note = fmt.Sprintf("At the agent heartbeat on %s, %d durable log batches were queued for delivery. This capture-time snapshot is not the investigation-period history and does not count records waiting in Windows logs, memory, or other queues.", at.Format("2006-01-02 15:04:05 UTC"), batches)
		return item
	}
	return item
}

// Connection-table direction is not provenance-qualified: existing Windows
// snapshots omit it and Linux proc snapshots infer it. Preserve observations
// without using either to claim an inbound origin.
func (report *serverInvestigation) addConnectionEvidence(rows []doris.ConnectionRow, source string, err error) {
	shown := 0
	coverage := serverEvidenceCoverage{Source: "Agent network connections", Included: &shown}
	if err != nil || source == analyticsSourceSmallPending {
		coverage.State = "Data unavailable"
		coverage.Note = "Connection analytics was unavailable at capture time."
	} else {
		coverage.State = "No matching activity found"
		coverage.Note = "No retained connection observations matched the checked interval. Connection direction is not verified."
		if source == analyticsSourceDoris && report.End.Sub(report.Start) > 14*24*time.Hour {
			coverage.State = "Data unavailable"
			coverage.Note = "The connection query checks at most 14 days; the complete investigation window was not checked."
		}
		for _, row := range rows {
			if strings.TrimSpace(row.ConnID) == "" || row.StartedAt.Before(report.Start) || row.StartedAt.After(report.End) {
				continue
			}
			report.Timeline = append(report.Timeline, serverEvidence{
				ID: "connection:" + row.ConnID, Source: "Agent network connections / " + source,
				ObservedAt: row.StartedAt,
				Summary:    fmt.Sprintf("Endpoint A %s; endpoint B %s; %s. Direction unverified.", forensicEndpoint(row.SrcIP, row.SrcPort), forensicEndpoint(row.DstIP, row.DstPort), row.Protocol),
			})
			shown++
		}
		if shown > 0 {
			coverage.State = "Observed"
			coverage.Note = "Up to 100 retained connection observations shown; total and direction are not verified. Addresses reflect collector endpoint order."
			if source == analyticsSourceDoris && report.End.Sub(report.Start) > 14*24*time.Hour {
				coverage.Note += " The connection query checks at most 14 days."
			}
		}
	}
	report.Coverage = append(report.Coverage, coverage)
}

func forensicEndpoint(ip string, port int) string {
	ip = strings.TrimSpace(ip)
	if ip == "" || net.ParseIP(ip) == nil || net.ParseIP(ip).IsUnspecified() {
		if port > 0 {
			return fmt.Sprintf("address unavailable (port %d)", port)
		}
		return "address unavailable"
	}
	if port <= 0 {
		return ip + " (port unavailable)"
	}
	return net.JoinHostPort(ip, fmt.Sprint(port))
}

func (report *serverInvestigation) addRetainedEvidence(family string, retained storage.ForensicRetainedEvents, err error) {
	report.addRetainedEvidenceWithGeo(context.Background(), family, retained, err, nil)
}

func (report *serverInvestigation) addRetainedEvidenceWithGeo(ctx context.Context, family string, retained storage.ForensicRetainedEvents, err error, lookup localGeoLookup) {
	if err != nil || len(retained.Sources) == 0 {
		coverage := investigationCoverage(family, 0, 0, err)
		if err == nil && family == "Telemetry logs" {
			// A query of stored logs cannot establish collection completeness:
			// an agent can be offline or still working through its backlog.
			coverage.State = "Data unavailable"
			coverage.Note = "No telemetry records were retained at capture time. Collection may be delayed or incomplete; this does not establish that no activity occurred."
		}
		report.Coverage = append(report.Coverage, coverage)
		return
	}
	included := make(map[string]int)
	for _, event := range retained.Included {
		included[event.Source]++
		message := []rune(event.Summary)
		summary := event.Summary
		if len(message) > 2000 {
			summary = string(message[:2000]) + " [excerpt truncated]"
		}
		origin := event.Origin
		if len(origin) == 0 {
			origin = forensicWindowsInboundOrigin(event)
		}
		report.Timeline = append(report.Timeline, serverEvidence{
			ID: event.ID, Source: family + " / " + event.Source, ObservedAt: event.ObservedAt, Summary: summary,
			Windows: event.Windows, MessageRetained: event.MessageRetained, ExcerptTruncated: len(message) > 2000,
			Origin: forensicEventOrigin(ctx, origin, lookup),
		})
	}
	for _, source := range retained.Sources {
		item := investigationCoverage(family+" / "+source.Source, included[source.Source], source.Count, nil)
		item.Earliest, item.Latest = &source.Earliest, &source.Latest
		if included[source.Source] < source.Count {
			item.Note = "The report includes the newest 100 records across this source group."
		}
		if source.MaxWindowsDeliveryLagSeconds != nil && source.WindowsDeliveryLagSamples > 0 {
			item.Note += fmt.Sprintf(" For %d retained Windows records, the longest observed time from source event to server storage was %.0f seconds. Clock differences can affect this measure; it does not measure current backlog or establish completeness.", source.WindowsDeliveryLagSamples, *source.MaxWindowsDeliveryLagSeconds)
		}
		report.Coverage = append(report.Coverage, item)
	}
}

var forensicWindowsDirection = regexp.MustCompile(`(?mi)^\s*Direction:\s*Inbound\s*$`)
var forensicWindowsSourceAddress = regexp.MustCompile(`(?mi)^\s*Source Address:\s*(\S+)\s*$`)

// Windows Filtering Platform event 5156 identifies the source address and
// direction of an allowed connection. Require native metadata and explicit
// text; translated, truncated, or incomplete records remain unclassified.
func forensicWindowsInboundOrigin(event storage.ForensicRetainedEvent) map[string]string {
	if event.Windows["event_id"] != "5156" || !strings.EqualFold(event.Windows["channel"], "Security") ||
		!strings.EqualFold(event.Windows["provider"], "Microsoft-Windows-Security-Auditing") || !forensicWindowsDirection.MatchString(event.Summary) {
		return nil
	}
	match := forensicWindowsSourceAddress.FindStringSubmatch(event.Summary)
	if len(match) != 2 || net.ParseIP(match[1]) == nil {
		return nil
	}
	return map[string]string{"ip": match[1], "direction": "inbound"}
}

// Use only an explicit inbound public source and a local lookup. Event-supplied
// country labels cannot establish the provenance of a geolocation estimate.
func forensicEventOrigin(ctx context.Context, raw map[string]string, lookup localGeoLookup) map[string]string {
	ip := strings.TrimSpace(raw["ip"])
	if !strings.EqualFold(strings.TrimSpace(raw["direction"]), "inbound") || !isPublicRoutableIP(net.ParseIP(ip)) || lookup == nil {
		return nil
	}
	result, err := lookup(ctx, ip)
	if err != nil || result == nil {
		return nil
	}
	code := strings.ToUpper(strings.TrimSpace(result.Geo.CountryCode))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' || strings.TrimSpace(result.Source) == "" || strings.TrimSpace(result.GeoDatasetVersion) == "" {
		return nil
	}
	return map[string]string{"ip": ip, "country_code": code, "country": strings.TrimSpace(result.Geo.Country),
		"source": strings.TrimSpace(result.Source), "dataset_version": strings.TrimSpace(result.GeoDatasetVersion)}
}

func forensicCollectorGaps(labels map[string]any) ([]serverCollectorGap, bool) {
	raw, err := json.Marshal(labels["telemetry.collectors"])
	if err != nil {
		return nil, false
	}
	var states []serverCollectorGap
	if err := json.Unmarshal(raw, &states); err != nil {
		return nil, false
	}
	var gaps []serverCollectorGap
	available := false
	for _, state := range states {
		if state.Name == "" || state.State == "" {
			continue
		}
		available = true
		switch state.State {
		case "disabled", "stopped", "unsupported", "backoff":
			gaps = append(gaps, state)
		}
	}
	return gaps, available
}

func sortServerEvidence(items []serverEvidence) {
	slices.SortFunc(items, func(a, b serverEvidence) int {
		if order := b.ObservedAt.Compare(a.ObservedAt); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func (report *serverInvestigation) transition(actor uuid.UUID, input serverInvestigationInput, now time.Time) (int, string) {
	switch input.Action {
	case "trash", "restore":
		if actor != report.Analyst {
			return http.StatusForbidden, "Only the assigned analyst can move or restore this draft."
		}
		if input.Action == "trash" && report.State == "Draft" {
			report.State = "Trashed"
		} else if input.Action == "restore" && report.State == "Trashed" {
			report.State = "Draft"
		} else {
			return http.StatusConflict, "Only drafts can be moved to trash and only trashed drafts can be restored."
		}
	case "save", "submit":
		if actor != report.Analyst {
			return http.StatusForbidden, "Only the assigned analyst can edit findings."
		}
		if report.State != "Draft" && report.State != "Returned" {
			return http.StatusConflict, "This investigation is locked for review."
		}
		known := map[string]bool{}
		for _, item := range report.Timeline {
			known[item.ID] = true
		}
		for _, item := range report.Inventory {
			known[item.ID] = true
		}
		for _, id := range input.EvidenceIDs {
			if !known[id] {
				return http.StatusBadRequest, "Every evidence reference must belong to this investigation."
			}
		}
		input.Findings = strings.TrimSpace(input.Findings)
		if input.Action == "submit" && (input.Findings == "" || (len(input.EvidenceIDs) == 0 && len(known) != 0)) {
			return http.StatusBadRequest, "Add findings and cite supporting evidence where available."
		}
		assessment := report.Assessment
		if input.Assessment != nil {
			normalized := *input.Assessment
			normalized.Impact = strings.TrimSpace(normalized.Impact)
			normalized.NextAction = strings.TrimSpace(normalized.NextAction)
			assessment = &normalized
		}
		if assessment != nil {
			if message := assessment.validate(input.Findings, input.EvidenceIDs); message != "" {
				return http.StatusBadRequest, message
			}
		}
		report.Findings, report.EvidenceIDs, report.Assessment = input.Findings, input.EvidenceIDs, assessment
		if input.Action == "submit" {
			report.State = "Pending supervisor review"
		}
	case "approve", "return":
		if actor == report.Analyst {
			return http.StatusForbidden, "An independent supervisor must review this investigation."
		}
		if report.State != "Pending supervisor review" {
			return http.StatusConflict, "Only a pending investigation can be reviewed."
		}
		note := strings.TrimSpace(input.Note)
		if input.Action == "return" && note == "" {
			return http.StatusBadRequest, "Explain what the analyst should investigate further."
		}
		report.State = "Approved"
		if input.Action == "return" {
			report.State = "Returned"
		}
		report.Reviews = append(report.Reviews, serverInvestigationReview{actor, input.Action, note, now, input.Revision})
	default:
		return http.StatusBadRequest, "Unknown investigation action."
	}
	return http.StatusOK, ""
}

func (s *Server) handleServerInvestigation(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID, path []string) {
	roles := []string{roleViewer}
	if r.Method == http.MethodPost {
		roles = []string{roleOperator, roleInvestigator, roleAdmin}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	principal, ok := s.authorize(w, r, roles...)
	if !ok {
		return
	}
	if principal.Type != "user" {
		http.Error(w, "A signed-in user is required.", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		s.serverInvestigationError(w, err)
		return
	}
	if node == nil {
		http.NotFound(w, r)
		return
	}
	if !s.requireTenantAccess(w, r, principal, node.TenantID, roleViewer, roleOperator, roleInvestigator, roleCISO, roleAdmin) {
		return
	}
	store, ok := s.store.(serverInvestigationStorage)
	if !ok {
		http.Error(w, "Investigation storage unavailable.", http.StatusServiceUnavailable)
		return
	}
	var record storage.ServerInvestigationRecord
	var id uuid.UUID
	if len(path) == 0 && r.Method == http.MethodGet {
		items, err := store.ListServerInvestigations(ctx, node.TenantID, nodeID)
		if err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
		return
	}
	if len(path) >= 1 {
		id, err = uuid.Parse(path[0])
		if err != nil || id == uuid.Nil {
			http.NotFound(w, r)
			return
		}
		record, err = store.GetServerInvestigation(ctx, node.TenantID, nodeID, id)
		if err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		if len(path) >= 2 {
			if path[1] != "artifacts" {
				http.NotFound(w, r)
				return
			}
			s.handleServerForensicArtifacts(w, r, principal, node, id, record, path[2:])
			return
		}
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, record)
			return
		}
	}

	request := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	request.DisallowUnknownFields()
	var input serverInvestigationInput
	if request.Decode(&input) != nil || request.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid investigation request.", http.StatusBadRequest)
		return
	}
	actor := principalStorageUserID(s, ctx, principal)
	if actor == uuid.Nil {
		http.Error(w, "A named user is required.", http.StatusForbidden)
		return
	}
	now := time.Now().UTC()
	var report serverInvestigation
	event, status := "created", http.StatusCreated
	if id == uuid.Nil {
		if !s.requireTenantAccess(w, r, principal, node.TenantID, roleOperator, roleInvestigator, roleAdmin) {
			return
		}
		if !validInvestigationWindow(input.Start, input.End, now) {
			http.Error(w, "Select a past time range of up to 31 days.", http.StatusBadRequest)
			return
		}
		title := strings.TrimSpace(input.Title)
		if utf8.RuneCountInString(title) > 120 || strings.ContainsAny(title, "\r\n\t") {
			http.Error(w, "Use a single-line investigation title of up to 120 characters.", http.StatusBadRequest)
			return
		}
		id = uuid.New()
		report = serverInvestigation{ID: id, Title: title, NodeID: nodeID, Server: node.Hostname, OS: node.OS.String, Start: input.Start.UTC(), End: input.End.UTC(), CapturedAt: now, Analyst: actor, State: "Draft"}
		s.collectServerEvidence(ctx, node, &report)
	} else {
		roles := []string{roleOperator, roleInvestigator, roleAdmin}
		if input.Action == "approve" || input.Action == "return" {
			roles = []string{roleAdmin}
			if _, ok := s.authorize(w, r, roles...); !ok {
				return
			}
		}
		if !s.requireTenantAccess(w, r, principal, node.TenantID, roles...) {
			return
		}
		if input.Revision != record.Revision {
			http.Error(w, "Investigation changed. Reopen it before continuing.", http.StatusConflict)
			return
		}
		if err = json.Unmarshal(record.Document, &report); err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		if code, message := report.transition(actor, input, now); code != http.StatusOK {
			http.Error(w, message, code)
			return
		}
		event, status = input.Action, http.StatusOK
	}
	record.Document, err = json.Marshal(report)
	if err == nil {
		record.Revision, err = store.SaveServerInvestigation(ctx, node.TenantID, nodeID, id, record)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Investigation changed. Reopen it before continuing.", http.StatusConflict)
		return
	}
	if err != nil {
		s.serverInvestigationError(w, err)
		return
	}
	s.recordAudit(ctx, principal, node.TenantID, "server_investigation."+event, "server_investigation", id.String(), map[string]any{"node_id": nodeID, "revision": record.Revision, "state": report.State})
	writeJSON(w, status, record)
}

func (s *Server) serverInvestigationError(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Investigation not found.", http.StatusNotFound)
		return
	}
	s.logger.Error("server investigation operation failed", zap.Error(err))
	http.Error(w, "Investigation could not be loaded or saved.", http.StatusInternalServerError)
}
