package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/llm"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/google/uuid"
)

type forensicObservation struct {
	Ref  string `json:"citation"`
	Kind string `json:"observation"`
}

type forensicInput struct {
	Retained int                   `json:"retained_event_count"`
	Reviewed []forensicObservation `json:"observations"`
}

type forensicDraft struct {
	Review           string   `json:"review"`
	Citations        []string `json:"citations"`
	Retained         int      `json:"retained"`
	Reviewed         int      `json:"reviewed"`
	Model            string   `json:"model"`
	Facts            []string `json:"facts,omitempty"`
	EvidenceLimit    string   `json:"evidence_limit"`
	NextCheck        string   `json:"next_check,omitempty"`
	WithheldFindings int      `json:"withheld_findings,omitempty"`
}

type forensicFinding struct {
	Observation string   `json:"observation"`
	Citations   []string `json:"citations"`
}

func buildForensicInput(alert *storage.Alert) forensicInput {
	var input forensicInput
	events, _ := alert.Context["contributing_events"].([]any)
	refs, _ := alert.Context["evidence_refs"].([]any)
	for _, group := range []struct {
		prefix string
		rows   []any
	}{{"E", events}, {"R", refs}} {
		index := 0
		for _, raw := range group.rows {
			row, ok := raw.(map[string]any)
			if !ok || row == nil {
				continue
			}
			index++
			input.Retained++
			if len(input.Reviewed) >= 20 {
				continue
			}
			kind := forensicObservationKind(row)
			if kind == "" && group.prefix == "R" && alert.Source == "ip_behavior" {
				kind = "ip_reputation_evidence_reference"
			}
			if kind != "" {
				input.Reviewed = append(input.Reviewed, forensicObservation{Ref: fmt.Sprintf("%s%d", group.prefix, index), Kind: kind})
			}
		}
	}
	return input
}

func forensicObservationKind(row map[string]any) string {
	message, _ := row["message"].(string)
	eventType, _ := row["event_type"].(string)
	code := fmt.Sprint(row["source_event_id"])
	status, err := strconv.Atoi(fmt.Sprint(row["status_code"]))
	switch {
	case strings.Contains(strings.ToLower(message), "could not determine the identity of the sample"):
		return "biometric_sample_identification_failed"
	case eventType == "authentication.failure" || code == "4625":
		return "authentication_failure"
	case eventType == "authentication.success" || code == "4624":
		return "authentication_success"
	case err == nil && status >= 100 && status <= 599:
		return fmt.Sprintf("http_response_status_%d", status)
	case eventType == "network.flow" || eventType == "network.connection":
		return "network_connection_observed"
	default:
		return ""
	}
}

const forensicEvidenceLimit = "Insufficient evidence to determine root cause, impact, or whether an account or system was compromised."

func forensicEvidenceGuidance(input forensicInput) (string, string) {
	kind := input.Reviewed[0].Kind
	for _, obs := range input.Reviewed[1:] {
		if obs.Kind != kind && !(strings.HasPrefix(kind, "http_response_status_") && strings.HasPrefix(obs.Kind, "http_response_status_")) {
			return forensicEvidenceLimit, "Correlate the cited event types against the local timeline before attributing them to the same incident."
		}
	}
	switch {
	case strings.HasPrefix(kind, "http_response_status_"):
		return "Insufficient evidence to determine what caused the HTTP responses, whether they affected availability, or whether they were malicious.", "Compare the cited responses with local access logs and service health over the same period."
	case kind == "biometric_sample_identification_failed":
		return "Insufficient evidence to identify an account or determine why the biometric sample could not be identified. These observations do not establish account compromise.", "Correlate the cited biometric failures with local device health and authentication outcomes."
	case kind == "authentication_failure" || kind == "authentication_success":
		return "Insufficient evidence to determine who initiated the authentication or whether the activity was authorized.", "Correlate the cited authentication outcomes with local sign-in history and the expected access policy."
	case kind == "ip_reputation_evidence_reference":
		return "Insufficient evidence to establish that a connection occurred or that the reputation finding caused any impact.", "Check local network telemetry for the traffic associated with the reputation reference."
	default:
		return forensicEvidenceLimit, "Verify the cited connection against local flow records before assessing its purpose or impact."
	}
}

func forensicRecordedFacts(input forensicInput) []string {
	groups := map[string][]string{}
	var order []string
	for _, obs := range input.Reviewed {
		if groups[obs.Kind] == nil {
			order = append(order, obs.Kind)
		}
		groups[obs.Kind] = append(groups[obs.Kind], "["+obs.Ref+"]")
	}
	facts := make([]string, 0, len(order))
	for _, kind := range order {
		refs := groups[kind]
		facts = append(facts, formatForensicFinding(kind, refs))
	}
	return facts
}

func formatForensicFinding(kind string, refs []string) string {
	label := strings.ReplaceAll(kind, "_", " ")
	label = strings.Replace(label, "http response status ", "HTTP response status ", 1)
	return fmt.Sprintf("%s (%d) %s", label, len(refs), strings.Join(refs, " "))
}

func parseForensicDraft(raw string, input forensicInput) (forensicDraft, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "```json") && strings.HasSuffix(raw, "```") {
		raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(raw, "```json"), "```"))
	}
	var response struct {
		Findings []forensicFinding `json:"findings"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return forensicDraft{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return forensicDraft{}, errors.New("unexpected content after findings")
	}
	if len(response.Findings) == 0 || len(response.Findings) > len(input.Reviewed) {
		return forensicDraft{}, errors.New("invalid number of findings")
	}

	draft := forensicDraft{Retained: input.Retained, Reviewed: len(input.Reviewed), Facts: forensicRecordedFacts(input), Citations: []string{}}
	draft.EvidenceLimit, draft.NextCheck = forensicEvidenceGuidance(input)
	byRef := make(map[string]string, len(input.Reviewed))
	for _, obs := range input.Reviewed {
		byRef[obs.Ref] = obs.Kind
	}
	used := map[string]bool{}
	var verified []string
	for _, finding := range response.Findings {
		if !forensicFindingSupported(finding, byRef, used) {
			draft.WithheldFindings++
			continue
		}
		refs := make([]string, 0, len(finding.Citations))
		for _, ref := range finding.Citations {
			used[ref] = true
			refs = append(refs, "["+ref+"]")
		}
		draft.Citations = append(draft.Citations, finding.Citations...)
		verified = append(verified, formatForensicFinding(finding.Observation, refs))
	}
	draft.Review = strings.Join(verified, "\n")
	return draft, nil
}

func forensicFindingSupported(finding forensicFinding, byRef map[string]string, used map[string]bool) bool {
	if finding.Observation == "" || len(finding.Citations) == 0 || len(finding.Citations) > len(byRef) {
		return false
	}
	seen := map[string]bool{}
	for _, ref := range finding.Citations {
		if byRef[ref] != finding.Observation || seen[ref] || used[ref] {
			return false
		}
		seen[ref] = true
	}
	return true
}

// Retry once for an upstream service error, within the original deadline.
func generateForensicReview(ctx context.Context, client llm.Client, req llm.Request) (llm.Response, error) {
	response, err := client.Generate(ctx, req)
	var upstream llm.ProviderError
	if !errors.As(err, &upstream) || !llm.IsRetryableError(err) || upstream.StatusCode < 500 {
		return response, err
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return llm.Response{}, ctx.Err()
	case <-timer.C:
		return client.Generate(ctx, req)
	}
}

func forensicReviewFailure(err error) (int, string) {
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()) {
		return http.StatusGatewayTimeout, "Google Gemini timed out before returning a review."
	}
	var upstream llm.ProviderError
	if errors.As(err, &upstream) {
		// Never expose provider bodies or transport errors. They may contain private data.
		switch upstream.StatusCode {
		case http.StatusTooManyRequests:
			return http.StatusTooManyRequests, "Google Gemini reached its rate or quota limit (HTTP 429)."
		case http.StatusUnauthorized, http.StatusForbidden:
			return http.StatusBadGateway, fmt.Sprintf("Google Gemini rejected the tenant credentials or access (HTTP %d).", upstream.StatusCode)
		case http.StatusNotFound:
			return http.StatusBadGateway, "Google Gemini could not find the configured model (HTTP 404)."
		}
		if upstream.StatusCode >= 400 && upstream.StatusCode <= 599 {
			return http.StatusBadGateway, fmt.Sprintf("Google Gemini did not return a review (HTTP %d).", upstream.StatusCode)
		}
	}
	return http.StatusBadGateway, "Google Gemini did not return a review."
}

func (s *Server) handleAlertForensicReview(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	principal, ok := s.authorize(w, r, roleOperator, roleInvestigator, roleAdmin)
	if !ok {
		return
	}
	alert, ok := s.requireAlertTenantAccess(w, r, principal, id, roleOperator, roleInvestigator, roleAdmin)
	if !ok {
		return
	}
	input := buildForensicInput(alert)
	if len(input.Reviewed) == 0 {
		writeJSON(w, http.StatusOK, forensicDraft{Retained: input.Retained, Citations: []string{}, EvidenceLimit: "Insufficient evidence for AI review. No retained records support an allowlisted observation."})
		return
	}
	cfg, err := s.store.GetAIConfig(r.Context(), alert.TenantID)
	if err != nil {
		http.Error(w, "The tenant AI settings could not be loaded.", http.StatusInternalServerError)
		return
	}
	if cfg == nil || cfg.Provider != "google" || cfg.BaseURL != "" || cfg.Model == "" || cfg.APIKey == "" {
		http.Error(w, "This review requires the tenant's Google Gemini configuration with its default endpoint.", http.StatusServiceUnavailable)
		return
	}
	payload, err := json.Marshal(input)
	if err != nil {
		http.Error(w, "The reduced evidence could not be prepared.", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	client, err := s.aiClientForConfig(*cfg)
	if err != nil {
		http.Error(w, "The configured Gemini client could not be initialized.", http.StatusServiceUnavailable)
		return
	}
	if gemini, ok := client.(*llm.GeminiClient); ok {
		gemini.HTTPClient = &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	response, err := generateForensicReview(ctx, client, llm.Request{
		System:   "Group the supplied observations into findings. Copy each observation category exactly and cite only the labels with that exact category. Use each label at most once. Return JSON with findings, each containing observation and citations. Use no free text or inferred categories.",
		Messages: []llm.Message{llm.TextMessage(llm.RoleUser, string(payload))}, MaxTokens: 2400,
		JSONSchema: map[string]any{
			"type": "object", "required": []string{"findings"},
			"properties": map[string]any{
				"findings": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{
					"type": "object", "required": []string{"observation", "citations"},
					"properties": map[string]any{
						"observation": map[string]any{"type": "string"},
						"citations":   map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string"}},
					},
				}},
			},
		},
	})
	if err != nil {
		status, message := forensicReviewFailure(err)
		http.Error(w, message, status)
		return
	}
	draft, err := parseForensicDraft(llm.TextFromMessage(response.Message), input)
	if err != nil {
		limit, next := forensicEvidenceGuidance(input)
		writeJSON(w, http.StatusOK, forensicDraft{
			Retained: input.Retained, Reviewed: len(input.Reviewed), Citations: []string{},
			Facts:         forensicRecordedFacts(input),
			EvidenceLimit: limit + " Gemini draft withheld because the findings could not be verified against the cited evidence.", NextCheck: next,
		})
		return
	}
	draft.Model = cfg.Model
	writeJSON(w, http.StatusOK, draft)
}
