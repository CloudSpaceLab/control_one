package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/llm"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/stretchr/testify/require"
)

func TestForensicReviewReducedPayload(t *testing.T) {
	event := map[string]any{"message": "Could not determine the identity of the sample from sensor PRIVATE-123", "user_name": "private account", "src_ip": "192.0.2.20", "timestamp": "2026-12-16T11:00:00Z", "event_id": "private identifier"}
	events := []any{nil}
	for i := 0; i < 25; i++ {
		events = append(events, event)
	}
	input := buildForensicInput(&storage.Alert{Title: "private title", Context: map[string]any{"contributing_events": events}})
	require.Equal(t, 25, input.Retained)
	require.Len(t, input.Reviewed, 20)
	require.Equal(t, forensicObservation{"E1", "biometric_sample_identification_failed"}, input.Reviewed[0])
	payload, err := json.Marshal(input)
	require.NoError(t, err)
	for _, text := range []string{"PRIVATE-123", "private", "timestamp", "192.0.2.20", "message", "event_id", "user_name"} {
		require.NotContains(t, string(payload), text)
	}
}

func TestForensicReviewCitations(t *testing.T) {
	input := forensicInput{Retained: 50, Reviewed: []forensicObservation{
		{"E1", "http_response_status_401"},
		{"E2", "http_response_status_403"},
		{"E3", "http_response_status_403"},
	}}
	draft, err := parseForensicDraft(`{"findings":[
       {"observation":"http_response_status_200","citations":["E1"]},
       {"observation":"http_response_status_403","citations":["E2","E3"]}
    ]}`, input)
	require.NoError(t, err)
	require.Equal(t, 50, draft.Retained)
	require.Equal(t, 3, draft.Reviewed)
	require.Equal(t, 1, draft.WithheldFindings)
	require.Equal(t, "HTTP response status 403 (2) [E2] [E3]", draft.Review)
	require.Equal(t, []string{"E2", "E3"}, draft.Citations)
	require.Contains(t, draft.Facts, "HTTP response status 401 (1) [E1]")

	for _, invalid := range []string{
		`{"observation":"http_response_status_401","citations":["E1","E2"]}`,
		`{"observation":"http_response_status_401","citations":["E7"]}`,
		`{"observation":"http_response_status_401","citations":["E1","E1"]}`,
		`{"observation":"http_response_status_401","citations":[]}`,
	} {
		draft, err = parseForensicDraft(`{"findings":[`+invalid+`]}`, input)
		require.NoError(t, err)
		require.Equal(t, 1, draft.WithheldFindings)
		require.Empty(t, draft.Review)
		require.Empty(t, draft.Citations)
	}
	_, err = parseForensicDraft(`{"findings":[{"observation":"http_response_status_401","citations":["E1"],"claim":"Compromise confirmed"}]}`, input)
	require.Error(t, err)
}

type forensicReviewTestClient func(context.Context, llm.Request) (llm.Response, error)

func (f forensicReviewTestClient) Generate(ctx context.Context, req llm.Request) (llm.Response, error) {
	return f(ctx, req)
}

func TestForensicReviewProviderRecovery(t *testing.T) {
	request := llm.Request{Messages: []llm.Message{llm.TextMessage(llm.RoleUser, "synthetic reduced evidence")}}
	response := llm.Response{Message: llm.TextMessage(llm.RoleAssistant, "synthetic reply")}
	for _, tc := range []struct {
		name          string
		status, calls int
	}{
		{"transient", 503, 2}, {"quota", 429, 1}, {"credential", 403, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := forensicReviewTestClient(func(_ context.Context, req llm.Request) (llm.Response, error) {
				calls++
				require.Equal(t, request, req)
				if calls == 1 {
					return llm.Response{}, llm.ProviderError{StatusCode: tc.status, Body: "sensitive diagnostics"}
				}
				return response, nil
			})
			actual, err := generateForensicReview(context.Background(), client, request)
			require.Equal(t, tc.calls, calls)
			if tc.calls == 2 {
				require.NoError(t, err)
				require.Equal(t, response, actual)
			} else {
				require.Error(t, err)
				_, message := forensicReviewFailure(err)
				require.Contains(t, message, strconv.Itoa(tc.status))
				require.NotContains(t, message, "sensitive diagnostics")
			}
		})
	}
}
func TestForensicReviewAlertSpecificFacts(t *testing.T) {
	input := buildForensicInput(&storage.Alert{Source: "ip_behavior", Context: map[string]any{
		"contributing_events": []any{map[string]any{"status_code": float64(503), "path": "/private", "hostname": "private-host"}, map[string]any{"status_code": "999", "message": "private message"}},
		"evidence_refs":       []any{map[string]any{"request_id": "private-request"}},
	}})
	require.Equal(t, 3, input.Retained)
	require.Equal(t, []forensicObservation{{"E1", "http_response_status_503"}, {"R1", "ip_reputation_evidence_reference"}}, input.Reviewed)
	payload, err := json.Marshal(input)
	require.NoError(t, err)
	require.NotContains(t, string(payload), "private")
	draft, err := parseForensicDraft(`{"findings":[{"observation":"http_response_status_503","citations":["E1"]},{"observation":"ip_reputation_evidence_reference","citations":["R1"]}]}`, input)
	require.NoError(t, err)
	require.Contains(t, draft.Facts, "HTTP response status 503 (1) [E1]")
	require.Contains(t, draft.EvidenceLimit, "Insufficient evidence")
	empty := buildForensicInput(&storage.Alert{Context: map[string]any{"contributing_events": []any{map[string]any{"message": "unknown event"}}}})
	require.Empty(t, empty.Reviewed)
}
