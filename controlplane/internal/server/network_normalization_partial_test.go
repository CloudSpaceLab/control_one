package server

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPartialNetworkObservationsAreNotInventedAsConnections(t *testing.T) {
	tenant, node := uuid.New(), uuid.New()
	for _, ev := range []IngestedEvent{
		{Type: "conn.summary", TS: time.Now(), DstIP: "10.0.0.1", DstPort: 443, Protocol: "tcp"},
		{Type: "conn.open", TS: time.Now(), SrcIP: "0.0.0.0", SrcPort: 443, Protocol: "tcp", Details: map[string]any{"state": "LISTEN"}},
	} {
		if got := normalizeSecurityEvents(tenant, node, []IngestedEvent{ev}); len(got) != 0 {
			t.Fatalf("partial observation should retain original only: %#v", got)
		}
	}
	complete := IngestedEvent{Type: "conn.open", TS: time.Now(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", DstPort: 443, Protocol: "tcp"}
	if got := normalizeSecurityEvents(tenant, node, []IngestedEvent{complete}); len(got) != 1 || got[0].Details["event_type"] != "network.connection" {
		t.Fatalf("complete connection not normalized: %#v", got)
	}
}
