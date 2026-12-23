package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/doris"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/CloudSpaceLab/control_one/internal/contentpacks"
)

type scopedServerInvestigationStore struct {
	*fakeStore
	userID        uuid.UUID
	allowedTenant uuid.UUID
	listTenant    uuid.UUID
	listNode      uuid.UUID
	captures      int
	scopeChecked  bool
}

func (s *scopedServerInvestigationStore) ReadForensicRetainedEvents(_ context.Context, tenant, node uuid.UUID, start, end time.Time, security bool, limit int) (storage.ForensicRetainedEvents, error) {
	s.captures++
	s.scopeChecked = s.scopeChecked && tenant == s.allowedTenant && node == s.listNode && end.Sub(start) == time.Hour && limit == 100
	if security {
		return storage.ForensicRetainedEvents{}, nil
	}
	return storage.ForensicRetainedEvents{}, errors.New("source unavailable")
}

func TestServerInvestigationCaptureScope(t *testing.T) {
	store := &scopedServerInvestigationStore{fakeStore: &fakeStore{}}
	service := &Server{store: store}
	node := &storage.Node{ID: uuid.New(), TenantID: uuid.New()}
	now := time.Now()
	store.allowedTenant, store.listNode, store.scopeChecked = node.TenantID, node.ID, true
	report := serverInvestigation{Start: now.Add(-time.Hour), End: now}
	service.collectServerEvidence(context.Background(), node, &report)
	if store.captures != 2 || !store.scopeChecked {
		t.Fatal("historical queries must share the authorized server and interval")
	}
	if report.Coverage[0].State != "No matching activity found" ||
		report.Coverage[1].State != "Data unavailable" ||
		report.Coverage[2].State != "Data unavailable" ||
		report.Coverage[2].Source != "Agent network connections" ||
		report.Coverage[3].State != "Source not checked" {
		t.Fatalf("incorrect coverage distinctions: %+v", report.Coverage)
	}
}

func TestServerInvestigationConnectionEvidenceDoesNotInventOrigin(t *testing.T) {
	now := time.Now().UTC()
	report := serverInvestigation{Start: now.Add(-time.Hour), End: now}
	report.addConnectionEvidence([]doris.ConnectionRow{
		{ConnID: "retained", StartedAt: now.Add(-time.Minute), SrcIP: "8.8.8.8", DstIP: "10.0.0.2", Direction: "inbound", Protocol: "tcp"},
		{ConnID: "outside", StartedAt: now.Add(-2 * time.Hour)},
	}, analyticsSourceSmall, nil)
	if len(report.Timeline) != 1 || report.Timeline[0].Origin != nil || report.Timeline[0].ID != "connection:retained" || report.Coverage[0].State != "Observed" {
		t.Fatalf("unexpected evidence: %+v %+v", report.Timeline, report.Coverage)
	}
}

func TestForensicEndpointMissingAddresses(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		port int
		want string
	}{
		{"", 0, "address unavailable"}, {"0.0.0.0", 443, "address unavailable (port 443)"},
		{"192.0.2.1", 0, "192.0.2.1 (port unavailable)"}, {"2001:db8::1", 443, "[2001:db8::1]:443"},
	} {
		if got := forensicEndpoint(tc.ip, tc.port); got != tc.want {
			t.Errorf("%q:%d = %q, want %q", tc.ip, tc.port, got, tc.want)
		}
	}
}

func TestServerInvestigationRetainedBoundsAndGaps(t *testing.T) {
	latest := time.Now().UTC()
	earliest := latest.Add(-time.Hour)
	var report serverInvestigation
	report.addRetainedEvidence("Telemetry logs", storage.ForensicRetainedEvents{
		Sources: []storage.ForensicRetainedSource{
			{Source: "Security", Count: 125, Earliest: earliest, Latest: latest},
			{Source: "System", Count: 1, Earliest: earliest, Latest: earliest},
		},
		Included: []storage.ForensicRetainedEvent{{ID: "latest", Source: "Security", ObservedAt: latest}},
	}, nil)
	security, system := report.Coverage[0], report.Coverage[1]
	if *security.Retained != 125 || *security.Included != 1 || !security.Earliest.Equal(earliest) || !security.Latest.Equal(latest) ||
		*system.Retained != 1 || *system.Included != 0 || system.State != "Observed" {
		t.Fatalf("incorrect coverage after truncation: %+v", report.Coverage)
	}
	gaps, known := forensicCollectorGaps(map[string]any{"telemetry.collectors": []map[string]any{
		{"name": "logs/windows-security", "state": "running"},
		{"name": "procmon", "state": "disabled", "backoff_reason": "runtime profile disabled"},
	}})
	if !known || len(gaps) != 1 || gaps[0].Name != "procmon" || gaps[0].Reason == "" {
		t.Fatalf("incorrect collector gaps: %+v", gaps)
	}
}

func TestServerInvestigationEmptyTelemetryDoesNotAssertNoActivity(t *testing.T) {
	var report serverInvestigation
	report.addRetainedEvidence("Telemetry logs", storage.ForensicRetainedEvents{}, nil)
	if len(report.Coverage) != 1 || report.Coverage[0].State != "Data unavailable" {
		t.Fatalf("empty telemetry falsely asserted absence of activity: %+v", report.Coverage)
	}
}

func (s *scopedServerInvestigationStore) GetUser(_ context.Context, id uuid.UUID) (*storage.User, error) {
	if id != s.userID {
		return nil, nil
	}
	return &storage.User{ID: id}, nil
}

func (s *scopedServerInvestigationStore) UserHasTenantRole(_ context.Context, user, tenant uuid.UUID, _ []string) (bool, error) {
	return user == s.userID && tenant == s.allowedTenant, nil
}

func (s *scopedServerInvestigationStore) ListServerInvestigations(_ context.Context, tenant, node uuid.UUID) ([]storage.ServerInvestigationRecord, error) {
	s.listTenant, s.listNode = tenant, node
	return []storage.ServerInvestigationRecord{}, nil
}

func (s *scopedServerInvestigationStore) GetServerInvestigation(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (storage.ServerInvestigationRecord, error) {
	return storage.ServerInvestigationRecord{}, sql.ErrNoRows
}

func (s *scopedServerInvestigationStore) SaveServerInvestigation(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, storage.ServerInvestigationRecord) (int, error) {
	return 0, errors.New("unexpected write")
}

func TestServerInvestigationTenantAndServerScope(t *testing.T) {
	actor, tenant, node, otherNode := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	store := &scopedServerInvestigationStore{
		userID: actor, allowedTenant: tenant,
		fakeStore: &fakeStore{nodes: []storage.Node{
			{ID: node, TenantID: tenant}, {ID: otherNode, TenantID: uuid.New()},
		}},
	}
	service := &Server{store: store}
	for _, tc := range []struct {
		node   uuid.UUID
		path   []string
		status int
	}{
		{node, nil, http.StatusOK},
		{otherNode, nil, http.StatusForbidden},
		{node, []string{uuid.NewString()}, http.StatusNotFound},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = withPrincipal(req, &auth.Principal{Type: "user", Subject: actor.String(), Roles: []string{roleViewer}})
		rec := httptest.NewRecorder()
		service.handleServerInvestigation(rec, req, tc.node, tc.path)
		if rec.Code != tc.status {
			t.Fatalf("got %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
		}
	}
	if store.listTenant != tenant || store.listNode != node {
		t.Fatal("investigations query did not use the authorized tenant and node")
	}
}

func TestServerInvestigationTrash(t *testing.T) {
	analyst := uuid.New()
	report := serverInvestigation{Analyst: analyst, State: "Draft", Findings: "Saved evidence assessment"}
	for _, step := range []struct {
		actor  uuid.UUID
		action string
		code   int
		state  string
	}{
		{uuid.New(), "trash", http.StatusForbidden, "Draft"},
		{analyst, "trash", http.StatusOK, "Trashed"},
		{analyst, "submit", http.StatusConflict, "Trashed"},
		{uuid.New(), "restore", http.StatusForbidden, "Trashed"},
		{analyst, "restore", http.StatusOK, "Draft"},
		{analyst, "approve", http.StatusForbidden, "Draft"},
	} {
		code, _ := report.transition(step.actor, serverInvestigationInput{Action: step.action}, time.Now())
		if code != step.code || report.State != step.state || report.Findings != "Saved evidence assessment" {
			t.Fatalf("%s returned %d and left %q, want %d and %q with findings intact", step.action, code, report.State, step.code, step.state)
		}
	}
	report.State = "Approved"
	if code, _ := report.transition(analyst, serverInvestigationInput{Action: "trash"}, time.Now()); code != http.StatusConflict || report.State != "Approved" {
		t.Fatalf("approved investigation trash returned %d and left %q", code, report.State)
	}
}

func TestServerInvestigationReview(t *testing.T) {
	analyst, supervisor := uuid.New(), uuid.New()
	now := time.Now()
	report := serverInvestigation{Analyst: analyst, State: "Draft", Timeline: []serverEvidence{{ID: "event"}}}
	step := func(actor uuid.UUID, input serverInvestigationInput, want int, state string) {
		t.Helper()
		code, message := report.transition(actor, input, now)
		if code != want || report.State != state {
			t.Fatalf("%s: got %d %s (%s), want %d %s", input.Action, code, report.State, message, want, state)
		}
	}
	step(analyst, serverInvestigationInput{Action: "submit", Findings: "Observed event", EvidenceIDs: []string{"another server"}}, http.StatusBadRequest, "Draft")
	input := serverInvestigationInput{Action: "submit", Findings: "Observed event. Root cause undetermined.", EvidenceIDs: []string{"event"}}
	step(analyst, input, http.StatusOK, "Pending supervisor review")
	step(analyst, serverInvestigationInput{Action: "approve"}, http.StatusForbidden, "Pending supervisor review")
	step(analyst, input, http.StatusConflict, "Pending supervisor review")
	step(supervisor, serverInvestigationInput{Action: "return"}, http.StatusBadRequest, "Pending supervisor review")
	step(supervisor, serverInvestigationInput{Action: "return", Note: "Check the observed time.", Revision: 2}, http.StatusOK, "Returned")
	step(analyst, input, http.StatusOK, "Pending supervisor review")
	step(supervisor, serverInvestigationInput{Action: "approve", Revision: 4}, http.StatusOK, "Approved")
	if len(report.Reviews) != 2 || report.Reviews[1].Revision != 4 || report.Reviews[1].Reviewer != supervisor {
		t.Fatalf("incorrect review history: %+v", report.Reviews)
	}
}

func TestServerInvestigationWindowAndCoverage(t *testing.T) {
	now := time.Now()
	if !validInvestigationWindow(now.Add(-time.Hour), now, now) ||
		validInvestigationWindow(now, now.Add(time.Second), now) ||
		validInvestigationWindow(now.Add(-32*24*time.Hour), now, now) ||
		validInvestigationWindow(now, now, now) {
		t.Fatal("unexpected investigation time range validation")
	}
	for _, tc := range []struct {
		count int
		err   error
		state string
	}{
		{1, nil, "Observed"},
		{0, nil, "No matching activity found"},
		{0, errors.New("query unavailable"), "Data unavailable"},
	} {
		if result := investigationCoverage("logs", tc.count, tc.count, tc.err); result.State != tc.state {
			t.Fatalf("got %+v, want %s", result, tc.state)
		}
	}
	events := []serverEvidence{{ID: "older", ObservedAt: now.Add(-time.Second)}, {ID: "newer", ObservedAt: now}}
	sortServerEvidence(events)
	if events[0].ID != "newer" {
		t.Fatal("newest event must appear first")
	}
}

func TestServerInvestigationAssessmentBindsToCitedReview(t *testing.T) {
	analyst, supervisor := uuid.New(), uuid.New()
	report := serverInvestigation{Analyst: analyst, State: "Draft", Timeline: []serverEvidence{{ID: "E1"}}}
	input := serverInvestigationInput{Action: "save", Findings: "Observed a login.", Assessment: &serverInvestigationAssessment{
		Disposition: "suspicious", Severity: "low", Confidence: "medium", Impact: "  Unknown  ", NextAction: " Check source ",
	}}
	now := time.Now()
	if code, _ := report.transition(analyst, input, now); code != http.StatusBadRequest || report.Assessment != nil {
		t.Fatal("uncited assessment was accepted")
	}
	input.EvidenceIDs = []string{"E1"}
	input.Assessment.Severity = "invalid"
	if code, _ := report.transition(analyst, input, now); code != http.StatusBadRequest {
		t.Fatal("invalid severity was accepted")
	}
	input.Assessment.Severity = "low"
	if code, msg := report.transition(analyst, input, now); code != http.StatusOK {
		t.Fatalf("save assessment: %d %s", code, msg)
	}
	input.Assessment = nil // A legacy client can still submit the same cited findings.
	input.Action = "submit"
	if code, msg := report.transition(analyst, input, now); code != http.StatusOK {
		t.Fatalf("legacy submit: %d %s", code, msg)
	}
	if code, _ := report.transition(supervisor, serverInvestigationInput{Action: "approve", Revision: 2}, now); code != http.StatusOK {
		t.Fatal("approval failed")
	}
	if report.Assessment == nil || report.Assessment.Impact != "Unknown" || report.Assessment.NextAction != "Check source" {
		t.Fatalf("review changed the assessment: %+v", report.Assessment)
	}
}

func TestServerInvestigationReportsObservedWindowsDeliveryDelay(t *testing.T) {
	lag := 91.0
	now := time.Now().UTC()
	report := serverInvestigation{}
	report.addRetainedEvidenceWithGeo(context.Background(), "Telemetry logs", storage.ForensicRetainedEvents{
		Sources: []storage.ForensicRetainedSource{{Source: "Security", Count: 1, Earliest: now, Latest: now, MaxWindowsDeliveryLagSeconds: &lag, WindowsDeliveryLagSamples: 1}},
	}, nil, nil)
	if len(report.Coverage) != 1 || !strings.Contains(report.Coverage[0].Note, "91 seconds") || !strings.Contains(report.Coverage[0].Note, "does not measure current backlog") {
		t.Fatalf("delivery delay must include its limitations: %+v", report.Coverage)
	}
}

type forensicQueueTestStore struct {
	*fakeStore
	rows            []storage.ContentPackSourceRuntimeStateRecord
	requestedTenant uuid.UUID
	requestedQuery  string
}

func (s *forensicQueueTestStore) ListContentPackSourceRuntimeStatesFiltered(_ context.Context, tenant uuid.UUID, filter storage.ContentPackSourceRuntimeStateFilter, _, _ int) ([]storage.ContentPackSourceRuntimeStateRecord, int, error) {
	s.requestedTenant, s.requestedQuery = tenant, filter.Query
	return s.rows, len(s.rows), nil
}

func TestForensicLogQueueCoverageScopeAndFreshness(t *testing.T) {
	tenant, nodeID := uuid.New(), uuid.New()
	now := time.Now().UTC()
	id := "node:" + nodeID.String() + "/control_one.agent_spool"
	state := contentpacks.SourceRuntimeState{SourceInstanceID: id, SourceID: "control_one.agent_spool", NodeID: nodeID.String(), LastHealthAt: &now, Labels: map[string]string{"log_spool_records": "3", "log_spool_max_bytes": "1024"}}
	store := &forensicQueueTestStore{fakeStore: &fakeStore{}, rows: []storage.ContentPackSourceRuntimeStateRecord{{TenantID: tenant, State: state}}}
	server := &Server{store: store}
	node := &storage.Node{ID: nodeID, TenantID: tenant}
	item := server.forensicLogQueueCoverage(context.Background(), node, now.Add(time.Minute))
	if store.requestedTenant != tenant || store.requestedQuery != id || item.State != "Observed" || !strings.Contains(item.Note, "3 durable log batches") || !strings.Contains(item.Note, "does not count") {
		t.Fatalf("incorrect scoped queue: %+v", item)
	}
	item = server.forensicLogQueueCoverage(context.Background(), node, now.Add(6*time.Minute))
	if item.State != "Data unavailable" || !strings.Contains(item.Note, "too old") {
		t.Fatalf("stale queue must be unavailable: %+v", item)
	}
	store.rows[0].TenantID = uuid.New()
	item = server.forensicLogQueueCoverage(context.Background(), node, now)
	if item.State != "Data unavailable" {
		t.Fatalf("cross-tenant queue leaked: %+v", item)
	}
}
