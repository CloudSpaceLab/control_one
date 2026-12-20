package server

import (
	"context"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/ipintel"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"io"
	"os"
	"testing"
)

func TestForensicEventOriginWithOfflineDatabase(t *testing.T) {
	path := os.Getenv("CONTROL_ONE_TEST_GEO_MMDB")
	if path == "" {
		t.Skip("offline DB-IP test database not configured")
	}
	provider, err := ipintel.NewDBIPMMDBProvider(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := provider.(io.Closer); ok {
		defer closer.Close()
	}
	origin := forensicEventOrigin(context.Background(), map[string]string{"ip": "8.8.8.8", "direction": "inbound"}, provider.Lookup)
	if origin == nil || origin["country_code"] == "" || origin["dataset_version"] == "" {
		t.Fatalf("missing sourced offline lookup: %#v", origin)
	}
	t.Logf("controlled lookup: %s, dataset %s", origin["country_code"], origin["dataset_version"])
}

func TestForensicWindowsInboundOriginRequiresNativeEvidence(t *testing.T) {
	event := storage.ForensicRetainedEvent{Windows: map[string]string{"event_id": "5156", "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing"}, Summary: "Direction: Inbound\nSource Address: 8.8.8.8\n"}
	if got := forensicWindowsInboundOrigin(event); got["ip"] != "8.8.8.8" || got["direction"] != "inbound" {
		t.Fatalf("missing explicit source: %#v", got)
	}
	for _, message := range []string{"Direction: Outbound\nSource Address: 8.8.8.8", "Source Address: 8.8.8.8", "Direction: Inbound\nSource Address: -"} {
		event.Summary = message
		if got := forensicWindowsInboundOrigin(event); got != nil {
			t.Fatalf("accepted insufficient evidence %#v", got)
		}
	}
	event.Summary = "Direction: Inbound\nSource Address: 8.8.8.8"
	event.Windows["event_id"] = "4624"
	if got := forensicWindowsInboundOrigin(event); got != nil {
		t.Fatalf("accepted different event: %#v", got)
	}
}

func TestForensicEventOriginRequiresInboundPublicIPAndProvenance(t *testing.T) {
	base := map[string]string{"ip": "8.8.8.8", "direction": "inbound", "country_code": "ZZ"}
	lookup := func(context.Context, string) (*ipintel.Enrichment, error) {
		return &ipintel.Enrichment{Source: "dbip-lite", GeoDatasetVersion: "2026-10", Geo: ipintel.GeoInfo{CountryCode: "US"}}, nil
	}
	if got := forensicEventOrigin(context.Background(), base, lookup); got == nil || got["country_code"] != "US" {
		t.Fatal("expected trusted local estimate, not event-supplied country")
	}
	for _, change := range []map[string]string{{"ip": "127.0.0.1"}, {"direction": "outbound"}} {
		input := make(map[string]string)
		for k, v := range base {
			input[k] = v
		}
		for k, v := range change {
			input[k] = v
		}
		if forensicEventOrigin(context.Background(), input, lookup) != nil {
			t.Fatalf("accepted unqualified origin: %#v", input)
		}
	}
	if forensicEventOrigin(context.Background(), base, nil) != nil {
		t.Fatal("accepted missing local lookup")
	}
}
