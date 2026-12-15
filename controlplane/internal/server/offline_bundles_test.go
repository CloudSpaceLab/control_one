package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/config"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/ipintel"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/migrate"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/offlinebundle"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/threatintel"
)

func TestPostgresOfflineBundlePublishesBeforeReassessment(t *testing.T) {
	dsn := os.Getenv("CONTROLONE_ADVISORY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("dedicated PostgreSQL advisory test database required")
	}
	ctx := context.Background()
	store, err := storage.New(zap.NewNop(), config.DatabaseConfig{URL: dsn, ApplyMigrations: true}, storage.Options{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, migrate.Apply(ctx, store.DB()))
	tenant, node := uuid.New(), uuid.New()
	_, err = store.CreateTenant(ctx, &storage.Tenant{ID: tenant, Name: "advisory-" + tenant.String()})
	require.NoError(t, err)
	_, err = store.CreateNode(ctx, &storage.Node{ID: node, TenantID: tenant, Hostname: "advisory-" + node.String()})
	require.NoError(t, err)
	arch := "amd64"
	require.NoError(t, store.ReplaceNodePackages(ctx, node, []storage.NodePackage{{
		NodeID: node, Name: "openssl", Version: "3.0.2-0ubuntu1.14", Source: "apt", Arch: &arch,
	}}))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	root := t.TempDir()
	s := &Server{
		logger: zap.NewNop(), store: store, offlineContentRoot: root,
		cfg: &config.Config{OfflineContent: config.OfflineContentConfig{
			Enabled: true, RootDir: root, PublicKeyFile: writeOfflinePublicKey(t, pub), MaxBundleBytes: 10 << 20,
		}},
	}
	authContext := context.WithValue(ctx, auth.ContextKeyPrincipal, &auth.Principal{Subject: "advisory-integration-admin", Roles: []string{roleAdmin}})
	request := func(path string, body []byte, wantCode int) string {
		t.Helper()
		requestContext, cancel := context.WithTimeout(authContext, 5*time.Second)
		defer cancel()
		req := httptest.NewRequestWithContext(requestContext, http.MethodPost, path+"?tenant_id="+tenant.String(), bytes.NewReader(body))
		rec := httptest.NewRecorder()
		if wantCode == http.StatusCreated {
			s.handleOfflineBundles(rec, req)
		} else {
			s.handleOfflineBundleSubroutes(rec, req)
		}
		require.Equal(t, wantCode, rec.Code, rec.Body.String())
		require.NoError(t, requestContext.Err(), "request should finish without waiting for its own publication lease")
		assessment, err := store.GetLatestNodeAssessment(ctx, tenant, node)
		require.NoError(t, err)
		require.NotNil(t, assessment)
		var evidence nodeAssessmentEvidence
		require.NoError(t, json.Unmarshal(assessment.Evidence, &evidence))
		require.NotEmpty(t, evidence.FeedGeneration)
		require.NoError(t, store.CheckVulnerabilityPublication(ctx, evidence.FeedGeneration))
		require.NotContains(t, evidence.Reasons, "published_feed_generation_mismatch")
		return evidence.FeedGeneration
	}
	path := "/api/v1/offline-bundles"
	bundle := "ubuntu-advisories-" + tenant.String()
	now := time.Now().UTC()
	first := request(path, makeServerVulnerabilityBundle(t, priv, bundle, "1", 1, now), http.StatusCreated)
	second := request(path, makeServerVulnerabilityBundle(t, priv, bundle, "2", 2, now), http.StatusCreated)
	require.NotEqual(t, first, second)
	rollback, err := json.Marshal(map[string]any{"bundle_id": bundle, "sequence": 1})
	require.NoError(t, err)
	require.Equal(t, first, request(path+"/"+bundle+"/rollback", rollback, http.StatusOK))
}

func TestOfflineBundleImportRecordsAuditAndEnablesOfflineEnrichment(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	root := t.TempDir()
	keyPath := writeOfflinePublicKey(t, pub)
	tenantID := uuid.New()
	userID := uuid.New()
	store := &offlineBundleFakeStore{fakeStore: &fakeStore{}, active: map[string]storage.OfflineContentBundle{}}
	s := &Server{
		logger:             zap.NewNop(),
		store:              store,
		cfg:                &config.Config{OfflineContent: config.OfflineContentConfig{Enabled: true, RootDir: root, PublicKeyFile: keyPath, MaxBundleBytes: 10 << 20}},
		offlineContentRoot: root,
	}
	body := makeServerOfflineBundle(t, priv, "c1-bank", "2026.05.18", 1, time.Now().UTC(), false)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/offline-bundles?tenant_id="+tenantID.String(), bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), auth.ContextKeyPrincipal, &auth.Principal{Subject: userID.String(), Roles: []string{roleAdmin}}))
	rec := httptest.NewRecorder()
	s.handleOfflineBundles(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(store.rows) != 1 || store.rows[0].BundleID != "c1-bank" {
		t.Fatalf("rows = %#v, want imported c1-bank", store.rows)
	}
	if len(store.audits) != 1 || store.audits[0].Status != "imported" {
		t.Fatalf("audits = %#v, want imported audit", store.audits)
	}
	enrich := s.lookupIPBehaviorEnrichment(context.Background(), uuid.Nil, "203.0.113.42", map[string]map[string]any{})
	if enrich["country_code"] != "NG" || enrich["asn"] != "AS64500" || enrich["content_bundle_id"] != "c1-bank" {
		t.Fatalf("offline enrichment = %#v, want NG/AS64500 provenance", enrich)
	}
}

func TestOfflineBundleImportRejectsInvalidSignatureAndAudits(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	root := t.TempDir()
	keyPath := writeOfflinePublicKey(t, pub)
	tenantID := uuid.New()
	store := &offlineBundleFakeStore{fakeStore: &fakeStore{}, active: map[string]storage.OfflineContentBundle{}}
	s := &Server{
		logger:             zap.NewNop(),
		store:              store,
		cfg:                &config.Config{OfflineContent: config.OfflineContentConfig{Enabled: true, RootDir: root, PublicKeyFile: keyPath, MaxBundleBytes: 10 << 20}},
		offlineContentRoot: root,
	}
	body := makeServerOfflineBundle(t, wrongPriv, "c1-bank", "2026.05.18", 1, time.Now().UTC(), false)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/offline-bundles?tenant_id="+tenantID.String(), bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), auth.ContextKeyPrincipal, &auth.Principal{Subject: uuid.NewString(), Roles: []string{roleAdmin}}))
	rec := httptest.NewRecorder()
	s.handleOfflineBundles(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body=%s, want 401", rec.Code, rec.Body.String())
	}
	if len(store.rows) != 0 {
		t.Fatalf("invalid bundle should not be recorded: %#v", store.rows)
	}
	if len(store.audits) != 1 || store.audits[0].Status != "rejected" {
		t.Fatalf("audits = %#v, want rejected audit", store.audits)
	}
}

func TestOfflineBundleImportUpsertsVulnerabilityFindingsFromSignedFeed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	root := t.TempDir()
	keyPath := writeOfflinePublicKey(t, pub)
	tenantID := uuid.New()
	nodeID := uuid.New()
	arch := "amd64"
	store := &offlineBundleFakeStore{
		fakeStore: &fakeStore{
			nodes: []storage.Node{{ID: nodeID, TenantID: tenantID, Hostname: "app-01"}},
			nodePackages: map[uuid.UUID][]storage.NodePackage{
				nodeID: {{
					NodeID:  nodeID,
					Name:    "openssl",
					Version: "3.0.2-0ubuntu1.14",
					Source:  "apt",
					Arch:    &arch,
				}},
			},
		},
		active: map[string]storage.OfflineContentBundle{},
	}
	s := &Server{
		logger:             zap.NewNop(),
		store:              store,
		cfg:                &config.Config{OfflineContent: config.OfflineContentConfig{Enabled: true, RootDir: root, PublicKeyFile: keyPath, MaxBundleBytes: 10 << 20}},
		offlineContentRoot: root,
	}
	body := makeServerVulnerabilityBundle(t, priv, "ubuntu-vuln", "2026.05.19", 3, time.Now().UTC())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/offline-bundles?tenant_id="+tenantID.String(), bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), auth.ContextKeyPrincipal, &auth.Principal{Subject: uuid.NewString(), Roles: []string{roleAdmin}}))
	rec := httptest.NewRecorder()
	s.handleOfflineBundles(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(store.vulnerabilityFindings) != 1 {
		t.Fatalf("vulnerability findings = %#v, want one", store.vulnerabilityFindings)
	}
	finding := store.vulnerabilityFindings[0]
	if finding.CVEID != "CVE-2026-0001" || finding.PackageName != "openssl" || finding.FixedVersion != "3.0.2-0ubuntu1.15" {
		t.Fatalf("finding lost CVE/package/fixed version evidence: %+v", finding)
	}
	if finding.EvidenceSource != "offline_vulnerability_feed" || finding.Evidence["feed_bundle"] != "ubuntu-vuln" {
		t.Fatalf("finding missing signed feed provenance: %+v", finding)
	}
}

func TestOfflineBundleImportMatchesAppDependencies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	root := t.TempDir()
	keyPath := writeOfflinePublicKey(t, pub)
	tenantID := uuid.New()
	nodeID := uuid.New()
	store := &offlineBundleFakeStore{
		fakeStore: &fakeStore{
			nodes: []storage.Node{{ID: nodeID, TenantID: tenantID, Hostname: "app-01"}},
			nodeAppDependencies: map[uuid.UUID][]storage.NodeAppDependency{
				nodeID: {{
					NodeID:    nodeID,
					TenantID:  tenantID,
					AppRoot:   "/srv/core-api",
					Ecosystem: "npm",
					Name:      "express",
					Version:   "4.18.2",
					PURL:      "pkg:npm/express@4.18.2",
				}},
			},
		},
		active: map[string]storage.OfflineContentBundle{},
	}
	s := &Server{
		logger:             zap.NewNop(),
		store:              store,
		cfg:                &config.Config{OfflineContent: config.OfflineContentConfig{Enabled: true, RootDir: root, PublicKeyFile: keyPath, MaxBundleBytes: 10 << 20}},
		offlineContentRoot: root,
	}
	feed := offlinebundle.VulnerabilityFeed{
		SchemaVersion: 1,
		Source:        "osv-offline",
		Advisories: []offlinebundle.VulnerabilityAdvisory{{
			CVEID:    "CVE-2026-APP1",
			Severity: "critical",
			AffectedPackages: []offlinebundle.VulnerabilityAffectedPkg{{
				Name:          "express",
				Source:        "npm",
				VersionScheme: "semver",
				VersionRange:  ">= 4.0.0, < 4.18.3",
				FixedVersion:  "4.18.3",
			}},
		}},
	}
	body := makeServerVulnerabilityBundleWithFeed(t, priv, "osv-vuln", "2026.05.29", 7, time.Now().UTC(), feed)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/offline-bundles?tenant_id="+tenantID.String(), bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), auth.ContextKeyPrincipal, &auth.Principal{Subject: uuid.NewString(), Roles: []string{roleAdmin}}))
	rec := httptest.NewRecorder()
	s.handleOfflineBundles(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(store.vulnerabilityFindings) != 1 {
		t.Fatalf("vulnerability findings = %#v, want one app dependency finding", store.vulnerabilityFindings)
	}
	finding := store.vulnerabilityFindings[0]
	if finding.PackageName != "express" || finding.PackageSource != "npm" || finding.CVEID != "CVE-2026-APP1" {
		t.Fatalf("finding lost app dependency evidence: %+v", finding)
	}
	if finding.Evidence["match_type"] != "explicit_version_range" {
		t.Fatalf("match_type = %#v, want explicit_version_range", finding.Evidence["match_type"])
	}
}

func TestOfflineBundleImportPreservesAdvisoryOmittedByNarrowerFeed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	root := t.TempDir()
	keyPath := writeOfflinePublicKey(t, pub)
	tenantID := uuid.New()
	nodeID := uuid.New()
	arch := "amd64"
	observedAt := time.Now().UTC()
	store := &offlineBundleFakeStore{
		fakeStore: &fakeStore{
			nodes: []storage.Node{{ID: nodeID, TenantID: tenantID, Hostname: "app-01"}},
			nodePackages: map[uuid.UUID][]storage.NodePackage{
				nodeID: {{
					NodeID:  nodeID,
					Name:    "openssl",
					Version: "3.0.2-0ubuntu1.13",
					Source:  "apt",
					Arch:    &arch,
				}},
			},
			vulnerabilityFindings: []storage.VulnerabilityFinding{{
				ID:               uuid.New(),
				TenantID:         tenantID,
				NodeID:           nodeID,
				PackageName:      "openssl",
				InstalledVersion: "3.0.2-0ubuntu1.13",
				PackageSource:    "apt",
				Arch:             arch,
				CVEID:            "CVE-2026-STALE",
				Severity:         "high",
				EvidenceSource:   "offline_vulnerability_feed",
				FirstSeenAt:      observedAt.Add(-time.Hour),
				LastSeenAt:       observedAt.Add(-time.Hour),
			}},
		},
		active: map[string]storage.OfflineContentBundle{},
	}
	s := &Server{
		logger:             zap.NewNop(),
		store:              store,
		cfg:                &config.Config{OfflineContent: config.OfflineContentConfig{Enabled: true, RootDir: root, PublicKeyFile: keyPath, MaxBundleBytes: 10 << 20}},
		offlineContentRoot: root,
	}
	body := makeServerVulnerabilityBundle(t, priv, "ubuntu-vuln", "2026.05.19", 3, time.Now().UTC())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/offline-bundles?tenant_id="+tenantID.String(), bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), auth.ContextKeyPrincipal, &auth.Principal{Subject: uuid.NewString(), Roles: []string{roleAdmin}}))
	rec := httptest.NewRecorder()
	s.handleOfflineBundles(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(store.vulnerabilityFindings) != 1 {
		t.Fatalf("vulnerability findings = %#v, want stale row only", store.vulnerabilityFindings)
	}
	if store.vulnerabilityFindings[0].ResolvedAt != nil {
		t.Fatalf("narrower feed must retain an omitted advisory: %+v", store.vulnerabilityFindings[0])
	}
}

func TestFixedBoundaryResolvesOnlyCoveredAdvisory(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	now := time.Now().UTC()
	node := storage.Node{ID: uuid.New(), TenantID: uuid.New()}
	arch := "amd64"
	baseStore := &fakeStore{nodePackages: map[uuid.UUID][]storage.NodePackage{node.ID: {{NodeID: node.ID, Name: "openssl", Version: "3.0.2-0ubuntu1.15", Source: "dpkg", Arch: &arch}}}}
	store := &nativeAssessmentFixtureStore{fakeStore: baseStore, snapshot: nativeFixtureSnapshot(baseStore.nodePackages[node.ID], now)}
	if err := store.UpsertNodeInventorySync(context.Background(), storage.NodeInventorySync{NodeID: node.ID, PackageCount: 1, LastFullSync: now}); err != nil {
		t.Fatal(err)
	}
	for _, cve := range []string{"CVE-TEST-COVERED", "CVE-TEST-OMITTED"} {
		store.vulnerabilityFindings = append(store.vulnerabilityFindings, storage.VulnerabilityFinding{ID: uuid.New(), NodeID: node.ID, TenantID: node.TenantID, PackageName: "openssl", InstalledVersion: "3.0.2-0ubuntu1.14", PackageSource: "dpkg", Arch: arch, CVEID: cve, EvidenceSource: "offline_vulnerability_feed"})
	}
	feed := offlinebundle.VulnerabilityFeed{SchemaVersion: 1, Advisories: []offlinebundle.VulnerabilityAdvisory{{CVEID: "CVE-TEST-COVERED", AffectedPackages: []offlinebundle.VulnerabilityAffectedPkg{{Name: "openssl", Source: "dpkg", VersionScheme: "debian", VersionRange: "< 3.0.2-0ubuntu1.15", FixedVersion: "3.0.2-0ubuntu1.15"}}}}}
	body := makeServerVulnerabilityBundleWithFeed(t, priv, "scoped-fix", "1", 1, now, feed)
	if _, err := offlinebundle.Import(context.Background(), bytes.NewReader(body), offlinebundle.ImportOptions{RootDir: root, PublicKey: pub, Now: now}); err != nil {
		t.Fatal(err)
	}
	s := &Server{logger: zap.NewNop()}
	if _, err := s.importOfflineVulnerabilityFeedFindingsForNode(context.Background(), store, root, node, now); err != nil {
		t.Fatal(err)
	}
	if store.vulnerabilityFindings[0].ResolvedAt == nil || store.vulnerabilityFindings[1].ResolvedAt != nil {
		t.Fatalf("incorrect advisory reconciliation: %+v", store.vulnerabilityFindings)
	}
	// The same fixed version in an old snapshot cannot certify remediation.
	store.vulnerabilityFindings[0].ResolvedAt = nil
	if err := store.UpsertNodeInventorySync(context.Background(), storage.NodeInventorySync{NodeID: node.ID, PackageCount: 1, LastFullSync: now.Add(-25 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.importOfflineVulnerabilityFeedFindingsForNode(context.Background(), store, root, node, now); err != nil {
		t.Fatal(err)
	}
	if store.vulnerabilityFindings[0].ResolvedAt != nil {
		t.Fatal("stale inventory resolved a finding")
	}
}

func TestUnavailableVulnerabilityFeedPreservesExistingFindings(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"missing", "expired", "tampered"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			now := time.Now().UTC()
			node := storage.Node{ID: uuid.New(), TenantID: uuid.New()}
			store := &fakeStore{
				nodePackages:          map[uuid.UUID][]storage.NodePackage{node.ID: {{NodeID: node.ID, Name: "openssl", Version: "3.0.2-0ubuntu1.14", Source: "apt"}}},
				vulnerabilityFindings: []storage.VulnerabilityFinding{{ID: uuid.New(), NodeID: node.ID, TenantID: node.TenantID, PackageName: "openssl", InstalledVersion: "3.0.2-0ubuntu1.14", PackageSource: "apt", CVEID: "CVE-TEST-RETAIN", EvidenceSource: "offline_vulnerability_feed", LastSeenAt: now.Add(-time.Hour)}},
			}
			if scenario != "missing" {
				importTime := now
				if scenario == "expired" {
					importTime = now.Add(-365 * 24 * time.Hour)
				}
				body := makeServerVulnerabilityBundle(t, priv, "qualification", "1", 1, importTime)
				receipt, err := offlinebundle.Import(context.Background(), bytes.NewReader(body), offlinebundle.ImportOptions{RootDir: root, PublicKey: pub, Now: importTime})
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "tampered" {
					if err := os.WriteFile(filepath.Clean(receipt.Contents[0].Active), []byte(`{"schema_version":1,"advisories":[]}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			s := &Server{logger: zap.NewNop()}
			if _, err := s.importOfflineVulnerabilityFeedFindingsForNode(context.Background(), store, root, node, now); err == nil {
				t.Fatal("expected assessment failure")
			}
			if len(store.vulnerabilityFindings) != 1 || store.vulnerabilityFindings[0].ResolvedAt != nil || !store.vulnerabilityFindings[0].LastSeenAt.Equal(now.Add(-time.Hour)) {
				t.Fatalf("failed assessment changed existing finding: %+v", store.vulnerabilityFindings)
			}
		})
	}
}

func TestIPBehaviorEnrichmentUsesLocalThreatIntelWithoutLiveLookup(t *testing.T) {
	tenantID := uuid.New()
	var providerCalls int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&providerCalls, 1)
		http.Error(w, "unexpected live lookup", http.StatusInternalServerError)
	}))
	defer upstream.Close()
	mgr := threatintel.New(threatintel.Config{
		RefreshInterval: time.Hour,
		HTTPTimeout:     time.Second,
		Sources: []threatintel.Source{staticThreatSource{indicators: []threatintel.Indicator{{
			TenantID:  tenantID.String(),
			IP:        "45.135.193.156",
			Feed:      "abuseipdb",
			Category:  "abuse",
			Score:     100,
			FirstSeen: time.Date(2026, 5, 18, 18, 0, 2, 0, time.UTC),
		}}}},
	}, zap.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mgr.Start(ctx)
	waitThreatIntelCurrent(t, mgr)

	s := &Server{
		logger:      zap.NewNop(),
		threatIntel: mgr,
		ipIntel: ipintel.New(config.IPIntelConfig{
			Enabled:        true,
			IpqueryBaseURL: upstream.URL,
			CacheTTL:       time.Minute,
			HTTPTimeout:    time.Second,
		}, ipintel.NewMemCache()),
	}
	enrich := s.lookupIPBehaviorEnrichment(context.Background(), tenantID, "45.135.193.156", map[string]map[string]any{})
	if got := atomic.LoadInt32(&providerCalls); got != 0 {
		t.Fatalf("request-path enrichment called live provider %d time(s)", got)
	}
	if enrich["reputation_score"] != 100 || firstThreatFeedName(enrich["threat_feeds"]) != "abuseipdb" {
		t.Fatalf("expected local blacklist enrichment, got %#v", enrich)
	}
}

type offlineBundleFakeStore struct {
	*fakeStore
	rows   []storage.OfflineContentBundle
	audits []storage.OfflineContentBundleAuditParams
	active map[string]storage.OfflineContentBundle
}

func (f *offlineBundleFakeStore) ActiveOfflineContentBundle(_ context.Context, tenantID uuid.UUID, bundleID string) (*storage.OfflineContentBundle, error) {
	if f.active == nil {
		return nil, nil
	}
	row, ok := f.active[tenantID.String()+"|"+bundleID]
	if !ok {
		return nil, nil
	}
	return &row, nil
}

func (f *offlineBundleFakeStore) ListOfflineContentBundles(_ context.Context, filter storage.OfflineContentBundleFilter, limit, offset int) ([]storage.OfflineContentBundle, int, error) {
	out := make([]storage.OfflineContentBundle, 0, len(f.rows))
	for _, row := range f.rows {
		if filter.TenantID != uuid.Nil && row.TenantID != filter.TenantID {
			continue
		}
		if filter.BundleID != "" && row.BundleID != filter.BundleID {
			continue
		}
		if filter.Status != "" && row.Status != filter.Status {
			continue
		}
		out = append(out, row)
	}
	total := len(out)
	if limit <= 0 {
		limit = 50
	}
	if offset > len(out) {
		return nil, total, nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], total, nil
}

func (f *offlineBundleFakeStore) RecordOfflineContentBundle(_ context.Context, p storage.RecordOfflineContentBundleParams) (*storage.OfflineContentBundle, error) {
	row := storage.OfflineContentBundle{
		ID:                   uuid.New(),
		TenantID:             p.TenantID,
		BundleID:             p.BundleID,
		Version:              p.Version,
		Sequence:             p.Sequence,
		Status:               p.Status,
		PublicKeyFingerprint: p.PublicKeyFingerprint,
		Signature:            p.Signature,
		ManifestSHA256:       p.ManifestSHA256,
		StoragePath:          p.StoragePath,
		Manifest:             p.Manifest,
		Contents:             p.Contents,
		Warnings:             p.Warnings,
		ImportedAt:           p.ImportedAt,
		CreatedAt:            p.ImportedAt,
		UpdatedAt:            p.ImportedAt,
	}
	f.rows = append(f.rows, row)
	if f.active == nil {
		f.active = map[string]storage.OfflineContentBundle{}
	}
	f.active[p.TenantID.String()+"|"+p.BundleID] = row
	return &row, nil
}

func (f *offlineBundleFakeStore) RecordOfflineContentBundleAudit(_ context.Context, p storage.OfflineContentBundleAuditParams) error {
	f.audits = append(f.audits, p)
	return nil
}

func writeOfflinePublicKey(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	path := t.TempDir() + "/offline.pub"
	if err := os.WriteFile(path, pub, 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return path
}

func makeServerOfflineBundle(t *testing.T, priv ed25519.PrivateKey, bundleID, version string, sequence int64, now time.Time, expired bool) []byte {
	t.Helper()
	content := []byte(`{"records":[{"cidr":"203.0.113.0/24","country":"Nigeria","country_code":"NG","asn":"AS64500","isp":"Offline ISP","reputation_score":77}]}`)
	sum := sha256.Sum256(content)
	expiresAt := now.Add(24 * time.Hour)
	if expired {
		expiresAt = now.Add(-time.Hour)
	}
	contentExpires := now.Add(24 * time.Hour)
	manifest := offlinebundle.Manifest{
		SchemaVersion: 1,
		BundleID:      bundleID,
		Version:       version,
		Sequence:      sequence,
		IssuedAt:      now.Add(-time.Hour),
		ExpiresAt:     expiresAt,
		Contents: []offlinebundle.ContentFile{{
			Type:      "ip_enrichment",
			Name:      "default",
			Version:   version,
			Path:      "content/ip-enrichment.json",
			SHA256:    hex.EncodeToString(sum[:]),
			ExpiresAt: &contentExpires,
		}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sig := ed25519.Sign(priv, manifestBytes)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	addServerTarFile(t, tw, offlinebundle.ManifestPath, manifestBytes)
	addServerTarFile(t, tw, offlinebundle.SignaturePath, []byte(base64.StdEncoding.EncodeToString(sig)))
	addServerTarFile(t, tw, "content/ip-enrichment.json", content)
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func makeServerVulnerabilityBundle(t *testing.T, priv ed25519.PrivateKey, bundleID, version string, sequence int64, now time.Time) []byte {
	t.Helper()
	feed := offlinebundle.VulnerabilityFeed{
		SchemaVersion: 1,
		Source:        "ubuntu-usn-offline",
		Advisories: []offlinebundle.VulnerabilityAdvisory{{
			CVEID:       "CVE-2026-0001",
			Severity:    "high",
			KEV:         true,
			AdvisoryURL: "https://vendor.example/advisories/CVE-2026-0001",
			References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"},
			AffectedPackages: []offlinebundle.VulnerabilityAffectedPkg{{
				Name:              "openssl",
				Source:            "apt",
				Arch:              "amd64",
				InstalledVersions: []string{"3.0.2-0ubuntu1.14"},
				FixedVersion:      "3.0.2-0ubuntu1.15",
			}},
		}},
	}
	return makeServerVulnerabilityBundleWithFeed(t, priv, bundleID, version, sequence, now, feed)
}

func makeServerVulnerabilityBundleWithFeed(t *testing.T, priv ed25519.PrivateKey, bundleID, version string, sequence int64, now time.Time, feed offlinebundle.VulnerabilityFeed) []byte {
	t.Helper()
	content, err := json.Marshal(feed)
	if err != nil {
		t.Fatalf("marshal vulnerability feed: %v", err)
	}
	sum := sha256.Sum256(content)
	contentExpires := now.Add(24 * time.Hour)
	manifest := offlinebundle.Manifest{
		SchemaVersion: 1,
		BundleID:      bundleID,
		Version:       version,
		Sequence:      sequence,
		IssuedAt:      now.Add(-time.Hour),
		ExpiresAt:     now.Add(24 * time.Hour),
		Contents: []offlinebundle.ContentFile{{
			Type:      offlinebundle.ContentTypeVulnerabilityFeed,
			Name:      "ubuntu",
			Version:   version,
			Path:      "content/vulnerability-feed.json",
			SHA256:    hex.EncodeToString(sum[:]),
			ExpiresAt: &contentExpires,
			Metadata: map[string]any{
				"import_modes": []string{"direct", "proxy", "airgapped"},
			},
		}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sig := ed25519.Sign(priv, manifestBytes)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	addServerTarFile(t, tw, offlinebundle.ManifestPath, manifestBytes)
	addServerTarFile(t, tw, offlinebundle.SignaturePath, []byte(base64.StdEncoding.EncodeToString(sig)))
	addServerTarFile(t, tw, "content/vulnerability-feed.json", content)
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func addServerTarFile(t *testing.T, tw *tar.Writer, name string, body []byte) {
	t.Helper()
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("write body: %v", err)
	}
}
