import type {TenantRoleChange,TenantRoleResponse} from '@/features/patch-management/tenantRoleTypes';
import type { ForensicArtifact, InvestigationUpdate, ServerInvestigation } from '@/features/server-forensics/types';
import type {OrganizationPolicy,OrganizationPolicyRecord,OrganizationPolicyResponse} from '@/features/patch-management/organizationTypes';
import type {PatchReviewResponse,PatchReviewPolicy,PatchReviewPolicyRecord,PatchPriorityInput,PatchPriorityDecision,PatchFindingTracking} from '@/features/patch-management/reviewTypes';
import type {PatchOperationsResponse,PatchReviewOperationsPolicy,PatchRetentionPreview} from '@/features/patch-management/operationsTypes';
// Use the same-origin Vite /api proxy in local development as well as in
// production.  Direct browser calls to localhost:8443 from a 127.0.0.1:4173
// page trigger CORS preflights before login and surface as "Failed to fetch".
const DEFAULT_API_BASE_URL = "";
const HTTP_STATUS_UNAUTHORIZED = 401;

export type HypervisorProvider = "aws" | "azure" | "vmware" | "libvirt";

export interface NetworkTarget {
	management_modes: string[];
  id: string;
  tenant_id: string;
  node_id?: string;
  family: string;
  type: string;
  subtype: string;
  hostname: string;
  display_name: string;
  site: string;
  group: string;
  vendor: string;
  model: string;
  platform: string;
  firmware: string;
  serial: string;
  lifecycle_state: string;
  reachability_state: string;
  collection_state: string;
  capabilities: string[];
  classification: TargetClassificationResponse;
  addresses: { address: string; purpose: string; source: string; confidence: number; current: boolean }[];
  last_observed_at?: string;
  last_successful_collection_at?: string;
}

export interface CreateNetworkTargetPayload {
  tenant_id: string;
  type: string;
  display_name: string;
  hostname?: string;
  site?: string;
  group?: string;
  management_addresses: string[];
}

export interface NetworkInventoryFact {
  value: unknown;
  protocol: string;
  source: string;
  observed_at: string;
}
export interface NetworkInventoryRecord {
  id: string;
  facts: Record<string, NetworkInventoryFact>;
}
export interface NetworkInventorySnapshot {
  state: string;
  adapter: string;
  observed_at: string;
  facts: Record<string, NetworkInventoryFact>;
  interfaces: NetworkInventoryRecord[];
  neighbors: NetworkInventoryRecord[];
  entities: NetworkInventoryRecord[];
  addresses: NetworkInventoryRecord[];
  vlans: NetworkInventoryRecord[];
  arp: NetworkInventoryRecord[];
  routes: NetworkInventoryRecord[];
  resources: NetworkInventoryRecord[];
  unavailable: string[];
  raw_evidence: NetworkInventoryRecord[];
}
export interface NetworkInventoryStatus {
  target_id: string;
  state: string;
  attempted_at?: string;
  completed_at?: string;
  snapshot?: NetworkInventorySnapshot;
}
export interface NetworkConfigurationFinding {
  id: string;
  status: 'finding' | 'not_observed' | 'unsupported';
  severity?: string;
  title: string;
  evidence?: string[];
  snapshot_id?: string;
  evidence_ref?: string;
  related_evidence_ref?: string;
}
export interface NetworkConfigurationSnapshot {
  id: string;
  tenant_id: string;
  target_id: string;
  source_id: string;
  source_type: string;
  adapter: string;
  adapter_version: string;
  format: string;
  content: string;
  content_hash: string;
  revision: number;
  observed_at: string;
  created_at: string;
  added: string[];
  removed: string[];
  findings: NetworkConfigurationFinding[];
}
export interface NetworkConfigurationHistory {
  target_id: string;
  state: 'ready' | 'not_collected';
  snapshots: NetworkConfigurationSnapshot[];
}

export interface NetworkCredentialConfig {
  username: string;
  password?: string;
  private_key?: string;
  passphrase?: string;
  host_key_fingerprint?: string;
  auth_protocol?: string;
  auth_secret?: string;
  priv_protocol?: string;
  priv_secret?: string;
}

export interface NetworkConnectionReceipt {
  id: string;
  tenant_id: string;
  credential_id: string;
  protocol: 'snmpv3' | 'ssh';
  address: string;
  port: number;
  state: 'testing' | 'authenticated' | 'auth_failed' | 'unreachable' | 'unsupported' | 'policy_blocked';
  completed_at?: string;
  result: {
    state: string;
    message: string;
    vendor: string;
    model: string;
    platform: string;
    suggested_type: string;
    confidence: number;
    evidence: string[];
    capabilities: string[];
    required_privileges: string;
  };
}

export interface NetworkOnboardingPolicy {
  allowed_cidrs: string[];
  source: 'database' | 'server_config';
  updated_at?: string;
}

export interface ListNetworkTargetsParams {
  tenantId?: string;
  search?: string;
  type?: string;
  site?: string;
  group?: string;
  vendor?: string;
  model?: string;
  platform?: string;
  firmware?: string;
  reachabilityState?: string;
  collectionState?: string;
  limit?: number;
  offset?: number;
}

export interface ProviderCredential {
  id: string;
  tenant_id: string;
  provider: HypervisorProvider;
  name: string;
  created_at: string;
  updated_at: string;
  rotated_at?: string;
}

export interface CreateProviderCredentialPayload {
  tenant_id: string;
  provider: HypervisorProvider;
  name: string;
  config: Record<string, unknown>;
}

export interface HypervisorHost {
  id: string;
  tenant_id: string;
  provider: HypervisorProvider;
  name: string;
  endpoint_url: string;
  credential_id?: string;
  datacenter?: string;
  labels: Record<string, unknown>;
  health_status: string;
  health_message?: string;
  last_verified_at?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateHypervisorHostPayload {
  tenant_id: string;
  provider: HypervisorProvider;
  name: string;
  endpoint_url: string;
  credential_id?: string;
  datacenter?: string;
  labels?: Record<string, unknown>;
}

export interface HypervisorHostVerifyResponse {
  host: HypervisorHost;
  status: string;
  message?: string;
}

export interface SeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface NodeCountsBreakdown {
  total: number;
  healthy: number;
  offline: number;
}

export interface ComplianceSnapshot {
  total: number;
  passed: number;
  failed: number;
}

// Executive Risk Dashboard Types
export interface RiskComponent {
  name: string;
  weight: number;
  raw_score: number;
  max_score: number;
  description: string;
}

export interface RiskScore {
  score: number;
  max_score: number;
  percent: number;
  trend_direction: "up" | "down" | "stable";
  trend_delta: number;
  components: RiskComponent[];
  calculated_at: string;
}

export interface MTTDMetrics {
  severity: string;
  mean_minutes: number;
  median_minutes: number;
  p95_minutes: number;
  event_count: number;
  period: string;
  calculated_at: string;
}

export interface MTTRMetrics {
  severity: string;
  mean_minutes: number;
  median_minutes: number;
  p95_minutes: number;
  remediation_count: number;
  period: string;
  calculated_at: string;
}

export interface RemediationVelocity {
  period: string;
  period_count: number;
  remediations: number;
  avg_per_period: number;
  trend_direction: "up" | "down" | "stable";
  trend_percent: number;
}

export interface FindingAging {
  severity: string;
  less_than_7_days: number;
  days_7_to_30: number;
  days_30_to_90: number;
  over_90_days: number;
  total_open: number;
}

export interface PeriodDelta {
  current: number;
  previous: number;
  delta_pct: number;
}

export interface SecurityEventSeriesPoint {
  ts: string;
  critical: number;
  high: number;
  total: number;
}

export interface ComplianceSeriesPoint {
  ts: string;
  pass_rate: number;
  total: number;
}

export interface DashboardOverview {
  tenant_id?: string;
  generated_at: string;
  node_counts: NodeCountsBreakdown;
  security_event_counts: SeverityBreakdown;
  health_incident_counts: SeverityBreakdown;
  compliance_summary: ComplianceSnapshot;
  rule_trigger_counts_24h: Record<string, number>;
  remediations_applied_24h: number;
  // Period-comparison fields (populated when ?period= is supplied)
  period?: string;
  security_event_delta?: PeriodDelta;
  rule_trigger_delta?: PeriodDelta;
  remediation_delta?: PeriodDelta;
  compliance_pass_rate?: number;
  compliance_pass_delta?: PeriodDelta;
  security_event_series?: SecurityEventSeriesPoint[];
  compliance_series?: ComplianceSeriesPoint[];
}

export type ControlRoomTone =
  | "healthy"
  | "warning"
  | "degraded"
  | "critical"
  | "info"
  | "unknown";

export interface ControlRoomMetric {
  label: string;
  value: string;
  tone: ControlRoomTone;
  hint?: string;
  drilldown?: string;
}

export interface ControlRoomDrilldownItem {
  label: string;
  value: string;
  tone: ControlRoomTone;
  hint?: string;
  drilldown?: string;
}

export interface ControlRoomLane {
  id:
    | "server-health"
    | "security"
    | "app-db-health"
    | "exposure"
    | "ip-behavior"
    | "patch-posture"
    | string;
  title: string;
  tone: ControlRoomTone;
  score: number;
  summary: string;
  primary_metric: ControlRoomMetric;
  secondary_metric: ControlRoomMetric;
  drilldown: string;
  updated_at: string;
  metrics: ControlRoomMetric[];
  items?: ControlRoomDrilldownItem[];
}

export interface ControlRoomIncident {
  id: string;
  title: string;
  severity: string;
  source: string;
  summary?: string;
  drilldown?: string;
  opened_at?: string;
}

export interface ControlRoomStaleWarning {
  id: string;
  tone: ControlRoomTone;
  message: string;
  drilldown?: string;
}

export interface ControlRoomIPFinding {
  id: string;
  source_ip?: string;
  country_code?: string;
  asn?: string;
  category: string;
  severity: string;
  score: number;
  reason: string;
  evidence?: Record<string, unknown>;
  last_seen_at: string;
  drilldown: string;
}

export interface ControlRoomIPBehavior {
  request_count: number;
  bytes_out: number;
  countries: IPBehaviorCountrySummary[];
  findings: ControlRoomIPFinding[];
}

export interface ControlRoomWebserver {
  id: string;
  node_id: string;
  kind: string;
  version?: string;
  service: string;
  config_path?: string;
  log_path?: string;
  error_log_path?: string;
  capture_ready: boolean;
  enforce_ready: boolean;
  vhosts?: Record<string, unknown>[];
  capabilities?: Record<string, unknown>;
  last_action?: ControlRoomWebserverAction;
  last_receipt?: ControlRoomWebserverReceipt;
  observed_at: string;
}

export interface ControlRoomWebserverAction {
  id: string;
  job_id?: string;
  action: string;
  status: string;
  result?: Record<string, unknown>;
  error_message?: string;
  created_at: string;
  updated_at: string;
}

export interface ControlRoomWebserverReceipt {
  id: string;
  action: string;
  validation_status: string;
  reload_status: string;
  rollback_ref?: string;
  checksum_before?: string;
  checksum_after?: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface ControlRoomWebservers {
  total: number;
  capture_ready: number;
  enforce_ready: number;
  instances: ControlRoomWebserver[];
}

export interface ControlRoomIsolationNode {
  id: string;
  hostname: string;
  mode: NetworkIsolationMode | string;
  active: boolean;
  expired: boolean;
  local_only: boolean;
  expires_at?: string;
  reason?: string;
  allowed_applications?: string[];
  allowlist_cidrs?: string[];
  updated_at?: string;
}

export interface ControlRoomIsolation {
  online: number;
  whitelist: number;
  airgapped: number;
  protected: number;
  whitelist_gaps: number;
  expired: number;
  expiring_soon: number;
  nodes: ControlRoomIsolationNode[];
}

export interface ControlRoomFirewallNode {
  node_id: string;
  hostname: string;
  firewall_type?: string;
  known: boolean;
  enabled: boolean;
  default_deny: boolean;
  stale: boolean;
  observed_at?: string;
}

export interface ControlRoomFirewall {
  enabled: number;
  disabled: number;
  unknown: number;
  default_deny: number;
  stale: number;
  nodes: ControlRoomFirewallNode[];
}

export interface ControlRoomPublicListener {
  node_id: string;
  hostname: string;
  process?: string;
  service_kind?: string;
  listen_addr: string;
  port: number;
  observed_at?: string;
  protection: string;
  exposure_state: string;
  tone: ControlRoomTone;
  recommended_action: string;
}

export interface ControlRoomExposure {
  public_listeners: ControlRoomPublicListener[];
}

export interface ControlRoomAction {
  id: string;
  label: string;
  tone: ControlRoomTone;
  count: number;
  drilldown: string;
}

export interface ControlRoomOverview {
  tenant_id: string;
  generated_at: string;
  period: string;
  lanes: ControlRoomLane[];
  top_incidents: ControlRoomIncident[];
  stale_warnings: ControlRoomStaleWarning[];
  ip_behavior: ControlRoomIPBehavior;
  webservers: ControlRoomWebservers;
  isolation: ControlRoomIsolation;
  firewall: ControlRoomFirewall;
  exposure?: ControlRoomExposure;
  pending_actions: ControlRoomAction[];
}

export type ExecutiveHealthState = "healthy" | "degraded" | "critical" | "unknown";
export type ExecutiveAttentionKind = "review" | "approval" | "intervention";

export type ExecutivePredictiveHealthState =
  | "available"
  | "calibrating"
  | "stale"
  | "unavailable";

export interface ControlRoomExecutiveGroup {
  name: string;
  state: ExecutiveHealthState;
  nodes_total: number;
  nodes_healthy: number;
  nodes_stale: number;
  nodes_offline: number;
  intentionally_isolated: number;
  predictive_risk?: "high" | "critical" | string;
  predictive_nodes_at_risk: number;
  drilldown: string;
}

export interface ControlRoomExecutivePredictiveHealth {
  state: ExecutivePredictiveHealthState;
  freshness_sla_seconds: number;
  scored_nodes: number;
  fresh_nodes: number;
  unscored_nodes: number;
  calibrating_nodes: number;
  stale_nodes: number;
  at_risk_nodes: number;
  latest_computed_at?: string;
}

export interface ControlRoomExecutiveEstate {
  groups_total: number;
  groups_healthy: number;
  groups_degraded: number;
  groups_critical: number;
  groups_unknown: number;
  nodes_total: number;
  nodes_healthy: number;
  predictive: ControlRoomExecutivePredictiveHealth;
  groups: ControlRoomExecutiveGroup[];
}

export interface ControlRoomExecutiveTopRule {
  rule_id: string;
  name: string;
  rule_type: string;
  severity: string;
  count: number;
  drilldown: string;
}

export interface ControlRoomExecutiveViolations {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  other: number;
  previous_total: number;
  delta_pct: number;
  top_rules: ControlRoomExecutiveTopRule[];
}

export interface ControlRoomExecutiveResponse {
  handled_automatically: number;
  blocked: number;
  contained: number;
  remediated: number;
  failed: number;
}

export interface ControlRoomExecutiveAttentionItem {
  id: string;
  kind: ExecutiveAttentionKind;
  severity: string;
  domain: string;
  title: string;
  reason?: string;
  created_at: string;
  drilldown: string;
}

export interface ControlRoomExecutiveAttention {
  total: number;
  critical: number;
  reviews: number;
  approvals: number;
  interventions: number;
  items: ControlRoomExecutiveAttentionItem[];
}

export interface ControlRoomExecutiveProtectionGap {
  type: string;
  count: number;
}

export interface ControlRoomExecutiveProtection {
  protected: number;
  total: number;
  percentage: number;
  gaps: number;
  gap_types: ControlRoomExecutiveProtectionGap[];
}

export interface ControlRoomExecutiveActivityPoint {
  ts: string;
  critical: number;
  high: number;
  total: number;
}

export interface ControlRoomExecutiveAvailability {
  estate: boolean;
  violations: boolean;
  response: boolean;
  attention: boolean;
  protection: boolean;
  activity: boolean;
}

export interface ControlRoomExecutiveOverview {
  tenant_id: string;
  generated_at: string;
  period: string;
  estate: ControlRoomExecutiveEstate;
  violations: ControlRoomExecutiveViolations;
  response: ControlRoomExecutiveResponse;
  attention: ControlRoomExecutiveAttention;
  protection: ControlRoomExecutiveProtection;
  activity: ControlRoomExecutiveActivityPoint[];
  availability: ControlRoomExecutiveAvailability;
}

export type CoverageDomain =
  | "telemetry"
  | "parser"
  | "detection"
  | "compliance"
  | "remediation"
  | "vulnerability"
  | "posture"
  | (string & {});

export type CoverageState =
  | "supported"
  | "partial"
  | "raw_only"
  | "unsupported"
  | "manual_evidence"
  | "stale"
  | "exception"
  | "not_applicable"
  | "unknown"
  | (string & {});

export type CoverageQualityState =
  | "production_tested"
  | "fixture_tested"
  | "manual"
  | "untested"
  | "unknown"
  | (string & {});

export interface CoverageDomainDefinition {
  domain: CoverageDomain;
  title: string;
  description: string;
}

export interface CoverageStateDefinition {
  state: CoverageState;
  description: string;
}

export interface CoverageQualityDefinition {
  state: CoverageQualityState;
  description: string;
}

export interface CoverageMatrixRow {
  id?: string;
  tenant_id?: string;
  domain: CoverageDomain;
  name?: string;
  title?: string;
  description?: string;
  state?: CoverageState;
  quality_state?: CoverageQualityState;
  source?: string;
  source_kind?: string;
  subject?: string;
  owner?: string;
  version?: string;
  risk_score?: number;
  severity?: string;
  evidence_count?: number;
  last_seen_at?: string;
  updated_at?: string;
  coverage_state?: CoverageState;
  quality?: CoverageQualityState | CoverageQualityState[];
  fixture_status?: CoverageQualityState;
  required_sources?: string[];
  controls?: string[];
  mitre_techniques?: string[];
  signals?: string[];
  evidence?: string[];
  gaps?: string[];
  false_positive_notes?: string;
  reason?: string;
  details?: string;
}

export interface CoverageMatrixSummary {
  total?: number;
  supported?: number;
  partial?: number;
  raw_only?: number;
  unsupported?: number;
  manual_evidence?: number;
  stale?: number;
  exception?: number;
  not_applicable?: number;
  unknown?: number;
  [state: string]: number | undefined;
}

export interface CoverageMatrixResponse {
  catalog_version?: string;
  scope?: 'global' | 'tenant' | (string & {});
  tenant_id?: string;
  generated_at?: string;
  domains?: CoverageDomainDefinition[];
  legend?: {
    states?: CoverageStateDefinition[];
    quality_states?: CoverageQualityDefinition[];
  };
  summary?: CoverageMatrixSummary;
  rows: CoverageMatrixRow[];
}

export interface CoverageMatrixParams {
  tenant_id?: string;
  domain?: CoverageDomain;
}

type RawCoverageMatrixResponse =
  | CoverageMatrixResponse
  | CoverageMatrixRow[]
  | {
      tenant_id?: string;
      catalog_version?: string;
      scope?: 'global' | 'tenant' | (string & {});
      generated_at?: string;
      domains?: CoverageDomainDefinition[];
      legend?: CoverageMatrixResponse['legend'];
      summary?: CoverageMatrixSummary;
      matrix?: CoverageMatrixRow[];
      rows?: CoverageMatrixRow[];
      data?: CoverageMatrixRow[];
      items?: CoverageMatrixRow[];
    };

function normalizeCoverageMatrixResponse(
  raw: RawCoverageMatrixResponse,
): CoverageMatrixResponse {
  if (Array.isArray(raw)) {
    return { rows: raw };
  }
  const envelope = raw as {
    tenant_id?: string;
    catalog_version?: string;
    scope?: 'global' | 'tenant' | (string & {});
    generated_at?: string;
    domains?: CoverageDomainDefinition[];
    legend?: CoverageMatrixResponse['legend'];
    summary?: CoverageMatrixSummary;
    matrix?: CoverageMatrixRow[];
    rows?: CoverageMatrixRow[];
    data?: CoverageMatrixRow[];
    items?: CoverageMatrixRow[];
  };
  const rows =
    envelope.rows ?? envelope.matrix ?? envelope.data ?? envelope.items ?? [];
  return {
    catalog_version: envelope.catalog_version,
    scope: envelope.scope,
    tenant_id: envelope.tenant_id,
    generated_at: envelope.generated_at,
    domains: envelope.domains,
    legend: envelope.legend,
    summary: envelope.summary,
    rows,
  };
}

// History + framework series
export interface RiskScorePoint {
  ts: string;
  score: number;
}
export interface RiskScoreHistory {
  points: RiskScorePoint[];
}
export interface RemediationVelocityPoint {
  ts: string;
  count: number;
}
export interface RemediationVelocityHistory {
  points: RemediationVelocityPoint[];
}
export interface FrameworkComplianceSummary {
  name: string;
  pass: number;
  fail: number;
  coverage: number;
}
export interface ComplianceByFramework {
  frameworks: FrameworkComplianceSummary[];
}

// Admin endpoints
export interface AdminSelfHealth {
  api_p95_ms: number;
  nats_lag_ms: number;
  db_p95_ms: number;
  queue_depth: number;
  status: "ok" | "degraded" | "down";
}

export interface AdminIngestSeriesPoint {
  ts: string;
  events_per_sec: number;
  bytes_per_sec: number;
}
export interface AdminIngestThroughput {
  series: AdminIngestSeriesPoint[];
  totals: { events: number; bytes: number };
}

export interface AdminTenantActivity {
  tenant_id: string;
  name: string;
  events_24h: number;
  nodes: number;
  users_active: number;
  last_seen?: string;
}
export interface AdminTenantsActivity {
  active_count: number;
  total_count: number;
  top: AdminTenantActivity[];
}

export interface AdminSLOEntry {
  name: string;
  target: number;
  actual: number;
  burn_rate: number;
  window: string;
}
export interface AdminSLO {
  slos: AdminSLOEntry[];
}

export interface AdminCapacity {
  disk_used: number;
  disk_total: number;
  analytics_mode?: string;
  analytics_status?: string;
  warehouse_status?: string;
  warehouse_configured?: boolean;
  doris_status: string;
  postgres_status: string;
  retention_days_remaining: number;
  projection?: {
    status?: string;
    read_check?: string;
    quick_check?: string;
    db_bytes?: number;
    wal_bytes?: number;
    shm_bytes?: number;
    total_bytes?: number;
    cache_mb?: number;
    checked_at?: string;
    last_error?: string;
  };
}

// Investigate / search
export interface ClassificationChip {
  label: string;
  tone?: "healthy" | "warning" | "degraded" | "critical" | "info" | "unknown";
  severity?:
    | "healthy"
    | "warning"
    | "degraded"
    | "critical"
    | "info"
    | "unknown"
    | string;
}

export interface SearchHit {
  type: string;
  id: string;
  score: number;
  snippet?: string;
  classification?: ClassificationChip[];
}
export interface SearchFacet {
  type: string;
  count: number;
}
export interface InvestigateSearchResult {
  facets: SearchFacet[];
  items: SearchHit[];
  next_cursor?: string;
}

export interface EntityDetail {
  type: string;
  id: string;
  classification?: ClassificationChip[];
  first_seen?: string;
  last_seen?: string;
  counts?: {
    events: number;
    alerts: number;
    audit: number;
    sessions: number;
    remediations: number;
  };
  meta?: Record<string, unknown>;
}

export interface LifecycleItem {
  ts: string;
  source: string;
  severity?: string;
  actor?: string;
  target?: string;
  summary: string;
  raw_id?: string;
  metadata?: Record<string, unknown>;
}
export interface EntityLifecycle {
  items: LifecycleItem[];
  next_cursor?: string;
}

export interface InvestigationTimelineItem {
  source_table?: string;
  source_record_id?: string;
  citation_ids?: string[];
  schema_version?: number;
  event_id?: string;
  raw_ref?: string;
  collector?: string;
  parser?: string;
  parser_status?: string;
  tenant_id: string;
  ts: string;
  node_id?: string;
  event_type: string;
  severity?: string;
  message?: string;
  correlation_id?: string;
  conn_id?: string;
  pid?: number;
  process_name?: string;
  user_name?: string;
  src_ip?: string;
  dst_ip?: string;
  dst_port?: number;
  path?: string;
  bytes_in?: number;
  bytes_out?: number;
  details?: Record<string, unknown>;
}

export interface InvestigationTimelineResult {
  source: string;
  tenant_id: string;
  since: string;
  until: string;
  scope: Record<string, string>;
  items: InvestigationTimelineItem[];
  citations?: Array<Record<string, unknown>>;
  guardrails?: string[];
  degraded?: boolean;
}

export interface RelatedEntity {
  type: string;
  id: string;
  score: number;
  co_occurrences: number;
}
export interface EntityRelated {
  related: RelatedEntity[];
}

export interface IpEnrichment {
  addr: string;
  classification?: ClassificationChip[];
  geo?: {
    country?: string;
    country_code?: string;
    city?: string;
    region?: string;
    asn?: number | string;
    org?: string;
    isp?: string;
    timezone?: string;
    latitude?: number;
    longitude?: number;
  };
  threat_feeds?: { feed: string; severity?: string; first_seen?: string }[];
  reputation_score?: number;
  source?: string;
  geo_dataset_version?: string;
  asn_dataset_version?: string;
  attribution?: string;
  attribution_url?: string;
}

export interface SavedSearch {
  id: string;
  tenant_id: string;
  owner_user_id: string;
  name: string;
  query: string;
  entity_type?: string;
  filters?: Record<string, unknown>;
  shared: boolean;
  created_at: string;
  updated_at: string;
}
export interface SavedSearchInput {
  name: string;
  query: string;
  entity_type?: string;
  filters?: Record<string, unknown>;
  shared?: boolean;
}

// Onboarding wizard
export type OnboardingProtocol = "ssh" | "winrm" | "rdp";
export type OnboardingAuth = "password" | "private_key" | "agent";
export interface TestConnectionPayload {
  protocol: OnboardingProtocol;
  host: string;
  port?: number;
  username?: string;
  auth?: OnboardingAuth;
  password?: string;
  private_key?: string;
  passphrase?: string;
  https?: boolean;
  skip_verify?: boolean;
  timeout_ms?: number;
}
export interface ConnectionProbe {
  reachable: boolean;
  latency_ms?: number;
  os?: string;
  os_version?: string;
  hostname?: string;
  architecture?: string;
  capabilities?: string[];
  banner?: string;
  distro?: string;
  cpu_count?: number;
  memory_mb?: number;
  detected_at: string;
}
export interface TestConnectionResult {
  ok: boolean;
  probe?: ConnectionProbe;
  error?: string;
}

export interface PortRule {
  id: string;
  tenant_id: string;
  policy_id?: string;
  name: string;
  port: number;
  protocol: "tcp" | "udp";
  expected_state: "open" | "closed";
  target_labels: Record<string, unknown>;
  severity: string;
  action: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreatePortRulePayload {
  tenant_id: string;
  policy_id?: string;
  name: string;
  port: number;
  protocol: "tcp" | "udp";
  expected_state: "open" | "closed";
  target_labels?: Record<string, unknown>;
  severity?: string;
  action?: string;
  enabled?: boolean;
}

export interface AlertAIReview {
  withheld_findings?: number;
  facts?: string[];
  evidence_limit?: string;
  next_check?: string;
  review: string;
  citations: string[];
  retained: number;
  reviewed: number;
  model: string;
}

export interface Alert {
  id: string;
  tenant_id: string;
  rule_id?: string;
  node_id?: string;
  source: string;
  severity: string;
  title: string;
  summary?: string;
  state: "open" | "acked" | "resolved";
  dedup_key?: string;
  context: Record<string, unknown>;
  opened_at: string;
  acked_at?: string;
  acked_by?: string;
  resolved_at?: string;
  resolved_by?: string;
  disposition?: AlertDisposition;
}

export type AlertDispositionValue =
  | "true_positive"
  | "false_positive"
  | "benign_positive"
  | "accepted_risk"
  | "suppressed"
  | "resolved";

export interface AlertDisposition {
  value: AlertDispositionValue;
  reason?: string;
  updated_at?: string;
  updated_by?: string;
  suppress_until?: string;
}

export interface UpdateAlertDispositionPayload {
  disposition: AlertDispositionValue;
  reason?: string;
  suppress_until?: string;
}

export interface AccessRequest {
  id: string;
  tenant_id: string;
  user_id?: string;
  target_node_id?: string;
  target_resource_type: "ssh" | "rdp" | "db";
  requested_access: string;
  justification?: string;
  status: "pending" | "approved" | "denied" | "expired" | "revoked";
  ttl_seconds: number;
  requested_at: string;
  decided_at?: string;
  decided_by?: string;
  decision_reason?: string;
  expires_at?: string;
}

export interface CreateAccessRequestPayload {
  tenant_id: string;
  target_node_id?: string;
  target_resource_type: "ssh" | "rdp" | "db";
  requested_access: string;
  justification?: string;
  ttl_seconds?: number;
}

export interface SessionRecording {
  id: string;
  node_id: string;
  user_id?: string;
  session_type: string;
  started_at: string;
  ended_at?: string;
  duration_seconds?: number;
  status: string;
  metadata?: Record<string, unknown>;
  artifact_path?: string;
  artifact_size_bytes?: number;
  checksum?: string;
  created_at: string;
  updated_at: string;
}

export type SessionEventKind =
  | "input"
  | "output"
  | "resize"
  | "command"
  | "other";

export interface SessionEvent {
  at: string;
  kind: SessionEventKind;
  payload: string;
  command?: string;
  cols?: number;
  rows?: number;
  sequence: number;
}

export interface SessionParsedResponse {
  session_id: string;
  data: SessionEvent[];
  count: number;
}

export type ThreatFeedType =
  | "spamhaus_drop"
  | "spamhaus_edrop"
  | "firehol_l1"
  | "tor_exit"
  | "abuseipdb"
  | "otx"
  | "custom_lines"
  | "custom_spamhaus";

export interface ThreatFeed {
  id: string;
  tenant_id: string;
  name: string;
  feed_type: ThreatFeedType;
  url?: string;
  has_api_key: boolean;
  score_floor: number;
  refresh_seconds: number;
  category?: string;
  enabled: boolean;
  last_status?: string;
  last_error?: string;
  last_indicator_count: number;
  last_refreshed_at?: string;
  created_at: string;
  updated_at: string;
}

export interface ThreatIntelIndicatorSample {
  feed?: string;
  category?: string;
  ip?: string;
  cidr?: string;
  score: number;
  first_seen?: string;
  evidence?: string;
}

export interface ThreatIntelSourceSummary {
  feed: string;
  category?: string;
  scope: "global" | "tenant";
  tenant_id?: string;
  indicators: number;
  max_score: number;
  sample?: ThreatIntelIndicatorSample[];
}

export interface ThreatIntelLookupResult {
  ip: string;
  listed: boolean;
  score: number;
  feeds: string[];
  matches: ThreatIntelIndicatorSample[];
}

export interface ThreatIntelSummary {
  available: boolean;
  generated_at?: string;
  total_indicators: number;
  global_indicators: number;
  tenant_indicators: number;
  sources: ThreatIntelSourceSummary[];
  lookup?: ThreatIntelLookupResult;
}

export interface CreateThreatFeedPayload {
  tenant_id: string;
  name: string;
  feed_type: ThreatFeedType;
  url?: string;
  api_key?: string;
  score_floor?: number;
  refresh_seconds?: number;
  category?: string;
  enabled?: boolean;
}

export interface UpdateThreatFeedPayload {
  name?: string;
  url?: string;
  api_key?: string;
  clear_api_key?: boolean;
  score_floor?: number;
  refresh_seconds?: number;
  category?: string;
  enabled?: boolean;
}

export interface SimulateResult {
  rule_type: string;
  window_days: number;
  nodes_would_fail: number;
  nodes_would_pass: number;
  summary: string;
  sample?: Record<string, unknown>[];
}

export interface ReportDesc {
  slug: string;
  title: string;
  description: string;
  default_range: string;
  formats: string[];
}

export interface Recommendation {
  kind: string;
  title: string;
  rationale: string;
  confidence: number;
  evidence: Record<string, unknown>;
  draft: Record<string, unknown>;
}

export interface LogRule {
  id: string;
  tenant_id: string;
  policy_id?: string;
  name: string;
  log_source: string;
  pattern: string;
  severity: string;
  window_seconds: number;
  threshold: number;
  action: string;
  target_labels: Record<string, unknown>;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateLogRulePayload {
  tenant_id: string;
  policy_id?: string;
  name: string;
  log_source: string;
  pattern: string;
  severity?: string;
  window_seconds?: number;
  threshold?: number;
  action?: string;
  target_labels?: Record<string, unknown>;
  enabled?: boolean;
}

export interface PaginatedItems<T> {
  items: T[];
  pagination: ServerPaginationMeta;
}

export interface Tenant {
  id: string;
  name: string;
  created_at: string;
}

export interface UpdateTenantPayload {
  name: string;
}

export interface CreateTenantPayload {
  name: string;
}

export type NodeState =
  | "enrollment_pending"
  | "active"
  | "enrollment_failed"
  | "retired";

export interface TargetClassificationResponse {
  source: string;
  confidence: number;
  evidence: string[];
}

export type TargetType =
  | "personal_pc"
  | "workstation"
  | "laptop"
  | "server"
  | "vm"
  | "cloud_instance"
  | "domain_controller"
  | "kiosk"
  | "unknown"
  | (string & {});

export type ReachabilityMode =
  | "outbound_only"
  | "direct_private"
  | "direct_public"
  | "overlay"
  | "offline_periodic"
  | "unknown"
  | (string & {});

export interface NetworkObservationResponse {
  kind: string;
  value: string;
  source: string;
  first_seen_at?: string;
  last_seen_at?: string;
  confidence: number;
}

export type LogDumpSource = "control_plane" | "node_agent";
export type LogDumpStatus =
  | "requested"
  | "capturing"
  | "captured"
  | "failed"
  | "expired"
  | "deleting";

export interface LogDump {
  id: string;
  tenant_id: string;
  node_id: string;
  job_id?: string;
  source: LogDumpSource;
  entity_filter: Record<string, unknown>;
  window_start: string;
  window_end: string;
  retention_days: 1 | 3 | 7 | 14 | 30;
  status: LogDumpStatus;
  artifact_sha256?: string;
  row_count: number;
  size_bytes: number;
  truncated: boolean;
  source_available?: boolean;
  source_reason?: string;
  error?: string;
  created_at: string;
  captured_at?: string;
  expires_at: string;
  expired: boolean;
  download_url?: string;
  preview_url?: string;
}

export interface CreateLogDumpPayload {
  tenant_id: string;
  node_id: string;
  source: LogDumpSource;
  window_start: string;
  window_end: string;
  entity_filter?: Record<string, string>;
  retention_days?: 1 | 3 | 7 | 14 | 30;
}

export interface LogDumpListResponse {
  data: LogDump[];
  pagination: {
    total: number;
    limit: number;
    offset: number;
  };
}

export interface LogDumpPreview {
  lines: string[];
  truncated: boolean;
}

export interface NodeIPGeo {
  ip: string;
  country?: string;
  country_code?: string;
  city?: string;
  region?: string;
  latitude?: number;
  longitude?: number;
  source?: string;
  geo_dataset_version?: string;
}

export interface NodeSummary {
  id: string;
  target_id?: string;
  tenant_id: string;
  hostname: string;
  os?: string;
  arch?: string;
  public_ip?: string;
  state: NodeState | string;
  last_seen_at?: string;
  first_scan_at?: string;
  agent_version?: string;
  labels?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  machine_id?: string;
  management_mode?: string;
  target_type?: TargetType;
  reachability_mode?: ReachabilityMode;
  install_context?: string;
  classification?: TargetClassificationResponse;
  network_observations?: NetworkObservationResponse[];
  ip_geo?: NodeIPGeo;
}

export interface ApprovedOfflineRepository {
  id: string;
  name: string;
  keyring_sha256: string;
  suite: string;
  component: string;
  enabled: boolean;
}

export interface OfflinePreparationStatus {
  job_id?: string;
  status: string;
  message?: string;
}

export interface FleetEnrollTarget {
  host: string;
  port?: number;
  user?: string;
}

export interface FleetEnrollRequest {
  targets: FleetEnrollTarget[];
  ssh_user?: string;
  // base64-encoded PEM
  ssh_key?: string;
  ssh_password?: string;
  token: string;
  tenant_id?: string;
  compliance_policy_id?: string;
  parallel?: number;
  labels?: Record<string, string>;
}

export interface FleetEnrollResponse {
  job_id: string;
  status: string;
  message: string;
}

export interface FleetEnrollResult {
  id: string;
  host: string;
  port: number;
  success: boolean;
  node_id?: string;
  error_message?: string;
  ssh_output?: string;
  duration_ms?: number;
  created_at: string;
}

export interface FleetEnrollStatus {
  job_id: string;
  status: string;
  results: FleetEnrollResult[];
}

export interface RegisterNodePayload {
  tenant_id?: string;
  tenant_name?: string;
  /** Optional — the installed agent will self-report the real hostname on first connect. */
  hostname?: string;
  os?: string;
  arch?: string;
  public_ip?: string;
  bootstrap_token: string;
}

export interface RegisterNodeResponse {
  node_id: string;
  tenant_id: string;
  intervals: Record<string, number>;
  provisioning_hints: string;
}

export type Node = NodeSummary;

export interface UpdateNodePayload {
  hostname?: string;
  os?: string;
  arch?: string;
  public_ip?: string;
  labels?: Record<string, unknown>;
}

export type NetworkIsolationMode = "online" | "whitelist" | "airgapped";

export interface NodeIsolationPayload {
  mode: NetworkIsolationMode;
  duration_seconds?: number;
  expires_at?: string;
  reason?: string;
  allowed_applications?: string[];
  allowlist_cidrs?: string[];
}

export interface APIClientOptions {
  baseUrl?: string;
  token?: string | null;
}

export interface ProfileUserDetails {
  id: string;
  display_name?: string;
  email?: string;
  created_at: string;
}

export interface Profile {
  subject: string;
  name: string;
  email: string;
  type: string;
  roles: string[];
  groups: string[];
  permissions?: string[];
  stored_roles?: string[];
  user?: ProfileUserDetails;
}

export interface GlobalRoleSourceEvidence {
	directory_migration_available?: boolean;
  execution_authority?: {directory_backed?: boolean; authentication_backed: boolean; configured: boolean; binding_present: boolean; detail: string} | null;
  authentication_migration_available?: boolean;
  authentication_authorities?: string[];
  administrator_changes_available?: boolean;
  revision: string;
  effective_roles: string[];
  grants: {assignment_id: string; role: string; source: string; expires_at: string | null}[];
}

export interface User {
  id: string;
  external_id: string;
  display_name?: string;
  email?: string;
  roles: string[];
  role_scope?: 'global';
  role_revision?: string;
  created_at: string;
}

export interface Role {
  id: string;
  name: string;
  description?: string;
  built_in?: boolean;
  created_at: string;
}

export interface ListUsersParams {
  limit?: number;
  offset?: number;
}

export interface UpdateUserRolesPayload {
  roles: string[];
  expected_revision: string;
}

export type JobStatus =
  | "queued"
  | "running"
  | "succeeded"
  | "failed"
  | "cancelled";

export interface JobEvent {
  id: string;
  status: JobStatus | string;
  message?: string;
  created_at: string;
}

export interface Job {
  id: string;
  tenant_id?: string;
  type: string;
  status: JobStatus | string;
  payload?: unknown;
  retries: number;
  max_retries: number;
  scheduled_at?: string;
  started_at?: string;
  finished_at?: string;
  created_at: string;
  updated_at: string;
  events?: JobEvent[];
}

export interface WorkerStatus {
  backend: string;
  started: boolean;
  queue_depth: number;
  active: number;
  last_error?: string;
  job_integrations?: Record<string, WorkerJobIntegrationStatus>;
}

export interface WorkerJobIntegrationStatus {
  mode: string;
  label: string;
  detail?: string;
  external: boolean;
  simulated: boolean;
  mutates_infrastructure: boolean;
}

export interface CreateJobRequest {
  type: string;
  tenant_id?: string;
  payload?: unknown;
  max_retries?: number;
}

export interface CreateComplianceScanRequest {
  tenant_id: string;
  node_ids?: string[];
  policies?: Record<string, string>;
}

export interface ComplianceScanResponse {
  job_ids: string[];
  count: number;
}

export interface ListJobsParams {
  tenantId?: string;
  status?: JobStatus | string;
  type?: string;
  limit?: number;
  offset?: number;
}

export interface ListTenantsParams {
  namePrefix?: string;
  limit?: number;
  offset?: number;
}

export interface ListNodesParams {
  tenantId?: string;
  hostnamePrefix?: string;
  limit?: number;
  offset?: number;
}

export interface Template {
  id: string;
  tenant_id?: string;
  name: string;
  provider: string;
  description?: string;
  labels: Record<string, string>;
  created_at: string;
  updated_at: string;
  archived_at?: string;
  promoted_version_id?: string;
  promoted_version?: TemplateVersion;
}

export interface TemplateVersion {
  id: string;
  version: number;
  checksum?: string;
  body: string;
  metadata_schema?: unknown;
  rollout_notes?: string;
  created_by?: string;
  created_at: string;
  promoted_at?: string;
}

export interface ListTemplatesParams {
  tenantId?: string;
  provider?: string;
  namePrefix?: string;
  includeArchived?: boolean;
  limit?: number;
  offset?: number;
}

export interface CreateTemplatePayload {
  tenant_id: string;
  name: string;
  provider: string;
  description?: string;
  labels?: Record<string, string>;
}

export interface UpdateTemplatePayload {
  name?: string;
  provider?: string;
  description?: string;
  labels?: Record<string, string>;
  archived?: boolean;
}

export interface ListTemplateVersionsParams {
  limit?: number;
  offset?: number;
}

export interface CreateTemplateVersionPayload {
  body: string;
  checksum?: string;
  metadata_schema?: unknown;
  rollout_notes?: string;
}

export type AssignmentScopeType =
  | "tenant"
  | "node"
  | "label_selector"
  | "cluster"
  | "hypervisor_host"
  | "enrollment_token";

export interface ScopedAssignmentPayload {
  tenant_id: string;
  scope_type: AssignmentScopeType;
  scope_id?: string;
  selector?: Record<string, unknown>;
  expires_at?: string;
}

export interface TemplateAssignment {
  id: string;
  template_id: string;
  tenant_id: string;
  scope_type: AssignmentScopeType;
  scope_id?: string;
  selector: Record<string, unknown>;
  assigned_at: string;
  assigned_by?: string;
  expires_at?: string;
}

export interface ComplianceResult {
  id: string;
  job_id: string;
  tenant_id?: string;
  node_id?: string;
  scan_id?: string;
  rule_id: string;
  passed: boolean;
  severity?: string;
  details?: string;
  remediation?: string;
  evidence?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  checked_at?: string;
  created_at: string;
}

export interface ComplianceSummary {
  total: number;
  passed: number;
  failed: number;
  by_severity: Record<string, number>;
  by_rule_id?: Record<string, number>;
  last_checked?: string;
}

export interface ComplianceTrend {
  date: string;
  passed: number;
  failed: number;
  total: number;
}

export interface ListComplianceResultsParams {
  tenant_id?: string;
  node_id?: string;
  job_id?: string;
  scan_id?: string;
  rule_id?: string;
  passed?: boolean;
  severity?: string;
  framework?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

export interface ComplianceTrendsParams {
  tenant_id?: string;
  node_id?: string;
  days?: number;
}

// ── Compliance policies ───────────────────────────────────────────────────────

export interface Policy {
  id: string;
  tenant_id?: string;
  name: string;
  description?: string;
  rule_type: string;
  enabled: boolean;
  labels: Record<string, string>;
  created_at: string;
  updated_at: string;
  archived_at?: string;
}

export interface PolicyVersion {
  id: string;
  version: number;
  rule_definition: string;
  checksum?: string;
  metadata?: Record<string, unknown>;
  created_by?: string;
  created_at: string;
  promoted_at?: string;
}

export interface PolicyAssignment {
  id: string;
  policy_id: string;
  tenant_id: string;
  node_id?: string;
  scope_type: AssignmentScopeType;
  scope_id?: string;
  selector: Record<string, unknown>;
  assigned_at: string;
  assigned_by?: string;
  expires_at?: string;
}

export interface CreatePolicyPayload {
  tenant_id: string;
  name: string;
  description?: string;
  rule_type: string;
  enabled: boolean;
  labels?: Record<string, string>;
}

export interface CreatePolicyAssignmentPayload extends ScopedAssignmentPayload {
  node_id?: string;
}

export interface CreatePolicyVersionPayload {
  rule_definition: string;
  checksum?: string;
  metadata?: Record<string, unknown>;
}

export interface ComplianceEvaluatePayload {
  node_id: string;
  region: string;
  rulesets: string[];
  certifications?: string[];
  policies?: Record<string, string>;
  use_real_scan?: boolean;
}

export interface ComplianceEvaluateResult {
  rule_id: string;
  passed: boolean;
  severity?: string;
  details?: string;
  remediation?: string;
  evidence?: Record<string, unknown>;
  checked_at?: string;
}

export interface ComplianceEvaluateResponse {
  results: ComplianceEvaluateResult[];
  metadata?: {
    no_policies_assigned?: boolean;
    [key: string]: unknown;
  };
}

export interface AuditLog {
  id: string;
  tenant_id?: string;
  actor_id?: string;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id?: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface ListAuditLogsParams {
  scope?: 'tenant' | 'global_identity';
  tenant_id?: string;
  actor_type?: string;
  action?: string;
  resource_type?: string;
  resource_id?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

export interface TelemetryMetric {
  id: string;
  tenant_id?: string;
  node_id?: string;
  metric_name: string;
  metric_value: number;
  metric_unit?: string;
  labels?: Record<string, string>;
  timestamp: string;
  created_at: string;
}

export interface TelemetryLog {
  id: string;
  tenant_id?: string;
  node_id?: string;
  log_level: string;
  log_message: string;
  log_source?: string;
  log_program?: string;
  labels?: Record<string, string>;
  timestamp: string;
  created_at: string;
}

export interface ListTelemetryMetricsParams {
  tenant_id?: string;
  node_id?: string;
  metric_name?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

export interface ListTelemetryLogsParams {
  tenant_id?: string;
  node_id?: string;
  log_level?: string;
  log_source?: string;
  search?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

export interface Webhook {
  id: string;
  tenant_id?: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  verify_ssl: boolean;
  timeout_seconds: number;
  retry_count: number;
  headers?: Record<string, unknown>;
  headers_configured?: boolean;
  secret_configured?: boolean;
  metadata?: Record<string, unknown>;
  last_triggered_at?: string;
  last_success_at?: string;
  last_failure_at?: string;
  failure_count: number;
  created_at: string;
  updated_at: string;
  created_by?: string;
}

export interface CreateWebhookPayload {
  tenant_id?: string;
  name: string;
  url: string;
  events: string[];
  secret?: string;
  enabled?: boolean;
  verify_ssl?: boolean;
  timeout_seconds?: number;
  retry_count?: number;
  headers?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export interface SecretGroup {
  id: string;
  tenant_id?: string;
  name: string;
  backend: string;
  endpoint?: string;
  sync_interval_seconds?: number;
  last_sync_at?: string;
  sync_status: string;
  sync_error?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateSecretGroupPayload {
  tenant_id?: string;
  name: string;
  backend: string;
  endpoint?: string;
  sync_interval_seconds?: number;
}

export interface SecretSync {
  id: string;
  secret_group_id: string;
  node_id?: string;
  secret_path: string;
  secret_version?: string;
  synced_at: string;
  sync_status: string;
  sync_error?: string;
  metadata?: Record<string, unknown>;
}

export interface EnrollmentToken {
  id: string;
  tenant_id: string;
  name: string;
  token?: string;
  max_nodes: number;
  nodes_enrolled: number;
  labels?: Record<string, string>;
  capabilities?: string[];
  expires_at: string;
  revoked_at?: string | null;
  created_by?: string | null;
  created_at: string;
}

export interface ListEnrollmentTokensParams {
  tenant_id?: string;
  limit?: number;
  offset?: number;
}

export interface CreateEnrollmentTokenPayload {
  name: string;
  tenant_id: string;
  max_nodes: number;
  ttl: string; // Go duration string, e.g. "24h"
  labels?: Record<string, string>;
  capabilities?: string[];
}

export interface BundleDownloadOptions {
  os: string;
  arch: string;
  token: string;
}

export interface ListSecretGroupsParams {
  tenant_id?: string;
  limit?: number;
  offset?: number;
}

export interface ListSecretSyncsParams {
  limit?: number;
  offset?: number;
}

export interface UpdateWebhookPayload {
  name?: string;
  url?: string;
  events?: string[];
  secret?: string;
  enabled?: boolean;
  verify_ssl?: boolean;
  timeout_seconds?: number;
  retry_count?: number;
  headers?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

export interface ListWebhooksParams {
  tenant_id?: string;
  enabled?: boolean;
  limit?: number;
  offset?: number;
}

interface ServerPaginationMeta {
  total: number;
  count: number;
  limit: number;
  offset: number;
  next_offset?: number | null;
  prev_offset?: number | null;
}

export interface PaginationMeta {
  total: number;
  count: number;
  limit: number;
  offset: number;
  nextOffset: number | null;
  prevOffset: number | null;
}

interface RawPaginatedResponse<T> {
  data: T[];
  pagination: ServerPaginationMeta;
}

export interface PaginatedResponse<T> {
  data: T[];
  pagination: PaginationMeta;
}

export interface TeamSummary {
  alerts_reviewed: number;
  alerts_resolved: number;
  cases_created: number;
  containment_actions: number;
  notes_added: number;
  active_analysts: number;
  avg_time_to_investigate_seconds: number;
  avg_time_to_resolve_seconds: number;
}

export interface TeamAnalystMetric {
  analyst_id: string;
  analyst_name: string;
  alerts_reviewed: number;
  alerts_resolved: number;
  cases_created: number;
  containment_actions: number;
  notes_added: number;
  avg_time_to_investigate_seconds: number;
}

export interface TeamTrendPoint {
  bucket: string;
  alerts_reviewed: number;
  alerts_resolved: number;
  cases_created: number;
  containment_actions: number;
  cases_closed: number;
}

export type TeamActivityKind =
  | 'alert_reviewed'
  | 'alert_resolved'
  | 'case_created'
  | 'containment'
  | 'note_added';

export interface TeamActivityItem {
  timestamp: string;
  kind: TeamActivityKind;
  actor_id?: string;
  actor_name?: string;
  detail: string;
  severity?: string;
  link_id?: string;
}

export interface TeamCoverageGaps {
  unreviewed_open_alerts: number;
  open_alerts_older_than_24h: number;
  stale_cases: number;
  active_analysts_last_7_days: number;
  inactive_analysts_90d: number;
}

export interface TeamMetricsResponse {
  summary: TeamSummary;
  analysts: TeamAnalystMetric[];
}

export interface TeamTrendsResponse {
  granularity: string;
  points: TeamTrendPoint[];
}

interface RawContentPackSourceProposalListResponse extends RawPaginatedResponse<ContentPackSourceProposal> {
  summary?: ContentPackSourceProposalSummary;
}

export interface ContentPackSourceProposalListResponse extends PaginatedResponse<ContentPackSourceProposal> {
  summary?: ContentPackSourceProposalSummary;
}

// Predictive server downtime — Use Case 5 (PR 31).
// risk_level is one of: low | medium | high | critical | calibrating.
// "calibrating" means the predict job hasn't seen enough samples yet
// (<24 per metric); the UI must surface "Calibrating (N/24 samples)"
// rather than render fake zeros.
export type NodeHealthRiskLevel =
  | "low"
  | "medium"
  | "high"
  | "critical"
  | "calibrating";

export interface NodeHealthScore {
  node_id: string;
  score: number;
  risk_level: NodeHealthRiskLevel;
  components: Record<string, unknown>;
  computed_at?: string;
}

export interface AIConfigResponse {
  tenant_id: string;
  provider: string;
  model: string;
  base_url: string;
  has_api_key: boolean;
  updated_at?: string;
}

export interface AIConfigPut {
  provider: string;
  model: string;
  base_url: string;
  /** Empty preserves the previously stored key. */
  api_key: string;
}

export interface AIAskToolTraceEntry {
  name: string;
  citation_id?: string;
  ok: boolean;
  error?: string;
  duration_ms: number;
}

export interface AIAskResponse {
  answer: string;
  citations?: string[];
  source_citations?: string[];
  tool_trace?: AIAskToolTraceEntry[];
  confidence?: string;
}

export interface SOCCaseEvidenceRef {
  id: string;
  kind: string;
}

export interface SOCCaseTimelineItem {
  timestamp: string;
  event: string;
  source: string;
  citation_id: string;
  description: string;
}

export interface SOCCaseCoverageBadge {
  id: string;
  label: string;
  tone: string;
}

export interface SOCCaseCitation {
  id?: string;
  kind?: string;
  table?: string;
  source_record_id?: string;
  tool?: string;
  label?: string;
  detail?: string;
}

export interface SOCUserRef {
  id: string;
  name: string;
}

export interface TeamUser {
  id: string;
  name: string;
  email?: string;
}

export interface Notification {
  id: string;
  tenant_id: string;
  recipient_id: string;
  actor_id?: string;
  actor_name?: string;
  kind: 'case_assigned' | 'case_mentioned' | 'patch_review_escalation';
  case_id: string;
  case_title: string;
  read_at?: string;
  created_at: string;
}

export interface SOCCaseNote {
  id: string;
  tenant_id: string;
  case_id: string;
  note: string;
  citations?: SOCCaseEvidenceRef[];
  mentions?: string[];
  audit_id: string;
  created_at: string;
  created_by?: string;
  guardrails: string[];
}

export interface SOCCase {
  case_id: string;
  tenant_id: string;
  node_id?: string;
  title: string;
  status: string;
  severity: string;
  source: string;
  trigger_type: string;
  trigger_event_type: string;
  dedup_key: string;
  summary: string;
  evidence?: Record<string, unknown>;
  evidence_refs?: SOCCaseEvidenceRef[];
  timeline: SOCCaseTimelineItem[];
  notes?: SOCCaseNote[];
  assignee?: SOCUserRef | null;
  mentioned_users?: SOCUserRef[];
  citations: SOCCaseCitation[];
  coverage_badges: SOCCaseCoverageBadge[];
  export_url: string;
  created_at: string;
  updated_at: string;
}

export interface SOCCaseExport {
  export_version: string;
  generated_at: string;
  tenant_id: string;
  case: SOCCase;
  evidence: SOCCaseEvidenceRef[];
  notes?: SOCCaseNote[];
  guardrails: string[];
}

export interface ListSOCCasesParams {
  tenantId?: string | null;
  status?: string;
  severity?: string;
  triggerType?: string;
  triggerEventType?: string;
  nodeId?: string;
  search?: string;
  since?: string;
  until?: string;
  sortBy?: string;
  sortOrder?: 'asc' | 'desc';
  includeNotes?: boolean;
  limit?: number;
  offset?: number;
}

export interface NodePackage {
  node_id: string;
  name: string;
  version: string;
  source: string;
  arch?: string | null;
  installed_at?: string | null;
  // Server-computed via name-pattern heuristic (kernel, libc, systemd,
  // Microsoft.*, etc.). The PackagesTab uses this to default-hide OS
  // baseline noise so operators see real application packages.
  is_system?: boolean;
}

export interface NodeAssessment {
  id: string;
  tenant_id: string;
  node_id: string;
  started_at: string;
  completed_at: string;
  status: 'partial' | 'expired' | 'unavailable' | 'unknown';
  current_status: 'partial' | 'expired' | 'unavailable' | 'unknown';
  current_reasons: string[];
  inventory_generation: string;
  evidence: {
    coverage: string;
    inventory_completeness: string;
    inventory_last_full_sync?: string;
    package_count: number;
    match_count: number;
    feed_generation: string;
    feeds: Array<{ name: string; sha256: string; bundle_id: string; sequence: number; expires_at?: string }>;
    reasons: string[];
    exclusions: Record<string, number>;
    version_schemes: Record<string, number>;
    findings_updated: boolean;
	removed_findings?: number;
	native_snapshot?: { scope: string; complete: boolean; observed_at: string; sha256: string; count: number };
  };
}

export interface PatchVerification {
  job_id: string;
  deployment_id: string;
  node_id: string;
  state: string;
  current_state: string;
  promotion_eligible: boolean;
	current_reasons?: string[];
  execution_completed_at?: string;
  updated_at: string;
  baseline: Array<{ name: string; installed_version: string; fixed_version?: string; cve_id: string }>;
  evidence: { reason?: string; assessment_id?: string };
}

export interface PatchHealthEvidence {
  current: boolean;
  evidence: { observed_at: string; boot_id: string; reboot_required: boolean | null; package_audit: string; service_health: string; services_complete: boolean; consumers_complete: boolean };
}

export interface UpdateCandidate {
  review?: {state: string; summary: string; evaluated_at: string; evidence_valid_until?: string; findings_addressed: string[]; dependencies: string; reboot: string; health: string; urgency: string; required_steps: string[]};
  name: string; arch: string; installed_version: string; inventory_generation: string;
  coverage: string; security_fix_applicable: boolean; repository_verified: boolean; version_relation: string; reason: string;
  fix_boundaries: Array<{ cve_id: string; severity: string; fixed_version: string; advisory_url: string; currently_affected?: boolean }>;
  repository_observation?: { candidate_version: string; observed_at: string; state: string; reason: string; repository: string; vendor: string; suite: string; component: string; expires_at: string; release_sha256: string; index_sha256: string; artifact_sha256: string };
}

export interface NodeService {
  id: string;
  node_id: string;
  tenant_id: string;
  pid: number;
  process: string;
  binary_path: string;
  working_dir?: string;
  command_line?: string;
  listen_addr: string;
  port: number;
  service_kind: string;
  probe_status?: number | null;
  probe_server?: string | null;
  probe_title?: string | null;
  probe_content_type?: string | null;
  app_root?: string;
  app_profile_id?: string;
  app_name?: string;
  app_confidence?: number;
  app_evidence?: string[];
  observed_at: string;
}

export interface TenantNodeService extends NodeService {
  node_hostname: string;
  node_target_type: string;
  node_state: string;
  node_last_seen_at?: string;
}


export interface AtRiskNode {
  node_id: string;
  tenant_id: string;
  hostname: string;
  score: number;
  risk_level: NodeHealthRiskLevel;
  components: Record<string, unknown>;
  computed_at: string;
}

export interface AtRiskFleetResponse {
  data: AtRiskNode[];
  total_count: number;
  critical: number;
  high: number;
}

async function safeErrorMessage(
  response: Response,
): Promise<string | undefined> {
  try {
    const text = (await response.text()).trim();
    if (!text) return response.statusText;
    try {
      const data = JSON.parse(text);
      if (data && typeof data === "object") {
        const record = data as Record<string, unknown>;
        for (const key of ["message", "error", "detail"]) {
          const value = record[key];
          if (typeof value === "string" && value.trim()) {
            return value.trim();
          }
        }
      }
    } catch {
      // Plain text http.Error bodies are common in the Go API.
    }
    const contentType = response.headers.get("Content-Type") ?? "";
    if (!contentType.toLowerCase().includes("html")) {
      return text.length > 500 ? `${text.slice(0, 500)}...` : text;
    }
  } catch {
    // ignore body parse errors
  }
  return response.statusText;
}

function filenameFromContentDisposition(
  disposition: string | null,
): string | undefined {
  if (!disposition) return undefined;
  const utf8 = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8?.[1]) {
    try {
      return decodeURIComponent(utf8[1].replace(/^"|"$/g, ""));
    } catch {
      return utf8[1].replace(/^"|"$/g, "");
    }
  }
  const plain = disposition.match(/filename="?([^";]+)"?/i);
  return plain?.[1];
}

export interface DownloadedFile {
  blob: Blob;
  filename?: string;
  contentType?: string;
  archiveId?: string;
  sha256?: string;
}

export class APIError extends Error {
  public readonly status: number;
  public readonly authReason?: string;

  constructor(message: string, status: number, authReason?: string) {
    super(message);
    this.name = "APIError";
    this.status = status;
    this.authReason = authReason;
  }
}

export interface SMTPSettings {
  host: string;
  port: number;
  tls_mode: 'starttls' | 'tls' | 'none';
  auth_enabled: boolean;
  username: string;
  sender_name: string;
  sender_email: string;
  recipients: string[];
  enabled: boolean;
  configured: boolean;
  password_configured: boolean;
  encryption_available: boolean;
}

export type UpdateSMTPSettings = Omit<SMTPSettings, 'configured' | 'password_configured' | 'encryption_available'> & { password?: string };

export class APIClient {
  async getSMTPSettings(tenantId: string): Promise<SMTPSettings> {
    return this.request(`/api/v1/settings/smtp?tenant_id=${encodeURIComponent(tenantId)}`);
  }

  async updateSMTPSettings(tenantId: string, settings: UpdateSMTPSettings): Promise<SMTPSettings> {
    return this.request(`/api/v1/settings/smtp?tenant_id=${encodeURIComponent(tenantId)}`, {
      method: 'PUT', body: JSON.stringify(settings),
    });
  }

  async testSMTPSettings(tenantId: string): Promise<{ ok: boolean; recipients: number }> {
    return this.request(`/api/v1/settings/smtp/test?tenant_id=${encodeURIComponent(tenantId)}`, { method: 'POST' });
  }

  private readonly baseUrl: string;
  private token: string | null | undefined;
  private unauthorizedHandler?: (reason?: string | null) => void;

  constructor({ baseUrl, token }: APIClientOptions = {}) {
    const configured =
      baseUrl ?? (import.meta.env.VITE_API_URL as string | undefined);
    this.baseUrl = APIClient.normalizeBase(configured);
    this.token = token ?? null;
  }

  /**
   * Normalize a base URL once. Every request path in this client starts with
   * `/api/v1/...`, so the base URL must never carry its own `/api` segment;
   * we strip trailing slashes plus an optional `/api` (or `/api/v1`) suffix
   * defensively so that mis-configured deploys don't produce `/api/api/...`.
   * Same-origin (PROD) is the default when nothing is configured.
   */
  static normalizeBase(configured: string | undefined | null): string {
    if (configured === undefined || configured === null) {
      return DEFAULT_API_BASE_URL;
    }
    if (configured === "") return "";
    let resolved = configured.replace(/\/+$/, "");
    resolved = resolved.replace(/\/api(?:\/v\d+)?$/i, "");
    return resolved;
  }

  setToken(token: string | null): void {
    this.token = token;
  }

  onUnauthorized(handler?: (reason?: string | null) => void): void {
    this.unauthorizedHandler = handler;
  }

  async getProfile(): Promise<Profile> {
    return this.request<Profile>("/api/v1/me");
  }

  // Email/password login. Returns a session token the caller stores via
  // AuthProvider.signIn; from then on every request is Bearer-authed
  // exactly like the legacy static-token path.
  async loginWithPassword(
    email: string,
    password: string,
  ): Promise<LoginResponse> {
    return this.request<LoginResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
  }

  async logout(): Promise<void> {
    await this.request<void>("/api/v1/auth/logout", { method: "POST" });
  }

  async getCurrentUser(): Promise<CurrentUser> {
    return this.request<CurrentUser>("/api/v1/auth/me");
  }

  // ---- RBAC ---------------------------------------------------------
  async listPermissions(): Promise<Permission[]> {
    return this.request<Permission[]>("/api/v1/permissions");
  }
  async listRolesWithPermissions(): Promise<RoleWithPermissions[]> {
    return this.request<RoleWithPermissions[]>("/api/v1/roles/permissions");
  }
  async setRolePermissions(
    roleId: string,
    permissions: string[],
  ): Promise<void> {
    await this.request<void>(
      `/api/v1/roles/${encodeURIComponent(roleId)}/permissions`,
      {
        method: "PUT",
        body: JSON.stringify({ permissions }),
      },
    );
  }
  async createCustomRole(payload: {
    name: string;
    description: string;
    permissions: string[];
  }): Promise<RoleWithPermissions> {
    return this.request<RoleWithPermissions>("/api/v1/roles/", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
  async deleteRole(roleId: string): Promise<void> {
    await this.request<void>(`/api/v1/roles/${encodeURIComponent(roleId)}`, {
      method: "DELETE",
    });
  }

  // ---- Custom dashboards -------------------------------------------
  async listDashboards(tenantId: string): Promise<CustomDashboard[]> {
    return this.request<CustomDashboard[]>(
      `/api/v1/dashboards?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }
  async getDashboard(id: string): Promise<CustomDashboard> {
    return this.request<CustomDashboard>(
      `/api/v1/dashboards/${encodeURIComponent(id)}`,
    );
  }
  async createDashboard(payload: {
    tenant_id: string;
    name: string;
    description?: string;
    shared?: boolean;
  }): Promise<CustomDashboard> {
    return this.request<CustomDashboard>("/api/v1/dashboards", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }
  async updateDashboard(
    id: string,
    payload: Partial<CustomDashboard>,
  ): Promise<void> {
    await this.request<void>(`/api/v1/dashboards/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }
  async deleteDashboard(id: string): Promise<void> {
    await this.request<void>(`/api/v1/dashboards/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }
  async createWidget(
    dashboardId: string,
    payload: WidgetPayload,
  ): Promise<DashboardWidget> {
    return this.request<DashboardWidget>(
      `/api/v1/dashboards/${encodeURIComponent(dashboardId)}/widgets`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }
  async updateWidget(
    dashboardId: string,
    widgetId: string,
    payload: WidgetPayload,
  ): Promise<void> {
    await this.request<void>(
      `/api/v1/dashboards/${encodeURIComponent(dashboardId)}/widgets/${encodeURIComponent(widgetId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }
  async deleteWidget(dashboardId: string, widgetId: string): Promise<void> {
    await this.request<void>(
      `/api/v1/dashboards/${encodeURIComponent(dashboardId)}/widgets/${encodeURIComponent(widgetId)}`,
      { method: "DELETE" },
    );
  }

  async listTenants(
    params: ListTenantsParams = {},
  ): Promise<PaginatedResponse<Tenant>> {
    const search = new URLSearchParams();
    if (params.namePrefix) {
      search.set("name_prefix", params.namePrefix);
    }
    if (typeof params.limit === "number") {
      search.set("limit", params.limit.toString());
    }
    if (typeof params.offset === "number") {
      search.set("offset", params.offset.toString());
    }

    const query = search.toString();
    const suffix = query ? `?${query}` : "";
    const response = await this.request<RawPaginatedResponse<Tenant>>(
      `/api/v1/tenants${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listNetworkTargets(options: ListNetworkTargetsParams = {}): Promise<PaginatedResponse<NetworkTarget>> {
    const search = new URLSearchParams({ family: 'network_security' });
    if (options.tenantId) search.set('tenant_id', options.tenantId);
    const filters: Array<[keyof ListNetworkTargetsParams, string]> = [
      ['search', 'search'], ['type', 'type'], ['site', 'site'], ['group', 'group'],
      ['vendor', 'vendor'], ['model', 'model'], ['platform', 'platform'], ['firmware', 'firmware'],
      ['reachabilityState', 'reachability_state'], ['collectionState', 'collection_state'],
    ];
    for (const [option, parameter] of filters) {
      const value = options[option];
      if (typeof value === 'string' && value.trim()) search.set(parameter, value.trim());
    }
    search.set('limit', String(options.limit ?? 20));
    search.set('offset', String(options.offset ?? 0));
    const response = await this.request<RawPaginatedResponse<NetworkTarget>>(`/api/v1/targets?${search}`);
    return { data: response.data, pagination: normalizePagination(response.pagination) };
  }

  async createNetworkTarget(payload: CreateNetworkTargetPayload): Promise<NetworkTarget> {
    return this.request<NetworkTarget>('/api/v1/targets', { method: 'POST', body: JSON.stringify(payload) });
  }

  async createNetworkCredential(payload: { tenant_id: string; name: string; protocol: 'snmpv3' | 'ssh'; config: NetworkCredentialConfig }): Promise<{ id: string }> {
    return this.request('/api/v1/network-onboarding/credentials', { method: 'POST', body: JSON.stringify(payload) });
  }

  async testNetworkConnection(payload: { tenant_id: string; credential_id: string; address: string; port: number }): Promise<NetworkConnectionReceipt> {
    return this.request('/api/v1/network-onboarding/tests', { method: 'POST', body: JSON.stringify(payload) });
  }

  async saveNetworkOnboarding(payload: { test_id: string; display_name: string; type: string; site: string; group: string; telemetry_sources: string[] }): Promise<NetworkTarget> {
    return this.request('/api/v1/network-onboarding/save', { method: 'POST', body: JSON.stringify(payload) });
  }

  async getNetworkOnboardingPolicy(): Promise<NetworkOnboardingPolicy> {
    return this.request('/api/v1/network-onboarding/policy');
  }

  async updateNetworkOnboardingPolicy(payload: { allowed_cidrs: string[] }): Promise<NetworkOnboardingPolicy> {
    return this.request('/api/v1/network-onboarding/policy', { method: 'PUT', body: JSON.stringify(payload) });
  }

  async getNetworkTarget(id: string): Promise<NetworkTarget> {
    return this.request<NetworkTarget>(`/api/v1/targets/${encodeURIComponent(id)}`);
  }

  async getNetworkInventory(id: string): Promise<NetworkInventoryStatus> {
    return this.request(`/api/v1/network-inventory/${encodeURIComponent(id)}`);
  }

  async getNetworkTelemetry(id: string): Promise<NetworkTelemetry> {
    return this.request(`/api/v1/network-telemetry/${encodeURIComponent(id)}`);
  }

  async configureNetworkSource(id: string, payload: NetworkSourceConfig): Promise<void> {
    await this.request(`/api/v1/network-telemetry/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
  }

  async refreshNetworkInventory(id: string): Promise<NetworkInventoryStatus> {
    return this.request(`/api/v1/network-inventory/${encodeURIComponent(id)}`, { method: 'POST', body: '{}' });
  }

  async getNetworkConfiguration(id: string): Promise<NetworkConfigurationHistory> {
    return this.request(`/api/v1/network-configuration/${encodeURIComponent(id)}`);
  }

  async listNodes(
    options: ListNodesParams = {},
  ): Promise<PaginatedResponse<NodeSummary>> {
    const search = new URLSearchParams();
    if (options.tenantId) {
      search.set("tenant_id", options.tenantId);
    }
    if (options.hostnamePrefix) {
      search.set("hostname_prefix", options.hostnamePrefix);
    }
    if (typeof options.limit === "number") {
      search.set("limit", options.limit.toString());
    }
    if (typeof options.offset === "number") {
      search.set("offset", options.offset.toString());
    }

    const query = search.toString();
    const suffix = query ? `?${query}` : "";
    const response = await this.request<RawPaginatedResponse<NodeSummary>>(
      `/api/v1/nodes${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async createLogDump(payload: CreateLogDumpPayload): Promise<LogDump> {
    return this.request<LogDump>("/api/v1/log-dumps", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async listLogDumps(params: {
    tenantId: string;
    nodeId?: string;
    source?: LogDumpSource;
    status?: LogDumpStatus;
    limit?: number;
    offset?: number;
  }): Promise<LogDumpListResponse> {
    const search = new URLSearchParams({ tenant_id: params.tenantId });
    if (params.nodeId) search.set("node_id", params.nodeId);
    if (params.source) search.set("source", params.source);
    if (params.status) search.set("status", params.status);
    if (typeof params.limit === "number") search.set("limit", String(params.limit));
    if (typeof params.offset === "number") search.set("offset", String(params.offset));
    return this.request<LogDumpListResponse>(
      `/api/v1/log-dumps?${search.toString()}`,
    );
  }

  async getLogDump(tenantId: string, dumpId: string): Promise<LogDump> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    return this.request<LogDump>(
      `/api/v1/log-dumps/${encodeURIComponent(dumpId)}?${search.toString()}`,
    );
  }

  async getLogDumpPreview(
    tenantId: string,
    dumpId: string,
  ): Promise<LogDumpPreview> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    return this.request<LogDumpPreview>(
      `/api/v1/log-dumps/${encodeURIComponent(dumpId)}/preview?${search.toString()}`,
    );
  }

  async downloadLogDump(
    tenantId: string,
    dumpId: string,
  ): Promise<DownloadedFile> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    return this.download(
      `/api/v1/log-dumps/${encodeURIComponent(dumpId)}/download?${search.toString()}`,
    );
  }

  async listJobs(params: ListJobsParams = {}): Promise<PaginatedResponse<Job>> {
    const search = new URLSearchParams();
    if (params.tenantId) {
      search.set("tenant_id", params.tenantId);
    }
    if (params.status) {
      search.set("status", params.status);
    }
    if (params.type) {
      search.set("type", params.type);
    }
    if (typeof params.limit === "number") {
      search.set("limit", params.limit.toString());
    }
    if (typeof params.offset === "number") {
      search.set("offset", params.offset.toString());
    }

    const query = search.toString();
    const suffix = query ? `?${query}` : "";
    const response = await this.request<RawPaginatedResponse<Job>>(
      `/api/v1/jobs${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getJob(jobId: string): Promise<Job> {
    const encoded = encodeURIComponent(jobId);
    return this.request<Job>(`/api/v1/jobs/${encoded}`);
  }

  async cancelJob(jobId: string): Promise<Job> {
    const encoded = encodeURIComponent(jobId);
    return this.request<Job>(`/api/v1/jobs/${encoded}/cancel`, {
      method: "POST",
    });
  }

  async getWorkerStatus(): Promise<WorkerStatus> {
    return this.request<WorkerStatus>("/api/v1/worker/status");
  }

  async createJob(payload: CreateJobRequest): Promise<Job> {
    return this.request<Job>("/api/v1/jobs", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async createComplianceScan(payload: CreateComplianceScanRequest): Promise<ComplianceScanResponse> {
    return this.request<ComplianceScanResponse>("/api/v1/compliance/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async createTenant(payload: CreateTenantPayload): Promise<Tenant> {
    return this.request<Tenant>("/api/v1/tenants", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async getTenant(tenantId: string): Promise<Tenant> {
    const encoded = encodeURIComponent(tenantId);
    return this.request<Tenant>(`/api/v1/tenants/${encoded}`);
  }

  async updateTenant(
    tenantId: string,
    payload: UpdateTenantPayload,
  ): Promise<Tenant> {
    const encoded = encodeURIComponent(tenantId);
    return this.request<Tenant>(`/api/v1/tenants/${encoded}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  async deleteTenant(tenantId: string): Promise<void> {
    const encoded = encodeURIComponent(tenantId);
    await this.request<void>(`/api/v1/tenants/${encoded}`, {
      method: "DELETE",
    });
  }

  async registerNode(
    payload: RegisterNodePayload,
  ): Promise<RegisterNodeResponse> {
    return this.request<RegisterNodeResponse>("/api/v1/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async getNode(nodeId: string): Promise<Node> {
    const encoded = encodeURIComponent(nodeId);
    return this.request<Node>(`/api/v1/nodes/${encoded}`);
  }

  async updateNode(nodeId: string, payload: UpdateNodePayload): Promise<Node> {
    const encoded = encodeURIComponent(nodeId);
    return this.request<Node>(`/api/v1/nodes/${encoded}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  async setNodeIsolation(
    nodeId: string,
    payload: NodeIsolationPayload,
  ): Promise<Node> {
    const encoded = encodeURIComponent(nodeId);
    return this.request<Node>(`/api/v1/nodes/${encoded}/isolation`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async deleteNode(nodeId: string): Promise<void> {
    const encoded = encodeURIComponent(nodeId);
    await this.request<void>(`/api/v1/nodes/${encoded}`, { method: "DELETE" });
  }

  async getNodeHealth(nodeId: string): Promise<NodeHealthScore> {
    const encoded = encodeURIComponent(nodeId);
    return this.request<NodeHealthScore>(`/api/v1/nodes/${encoded}/health`);
  }

  async repairNodeViaSSH(
    nodeId: string,
    payload: {
      ssh_user: string;
      ssh_key?: string; // base64-encoded PEM
      ssh_password?: string;
      host_override?: string;
      port?: number;
    },
  ): Promise<{
    job_id: string;
    host: string;
    port: number;
    expire_at: string;
    message: string;
  }> {
    const encoded = encodeURIComponent(nodeId);
    return this.request(`/api/v1/nodes/${encoded}/repair`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async listNodeServices(nodeId: string): Promise<{ data: NodeService[] }> {
    const encoded = encodeURIComponent(nodeId);
    return this.request<{ data: NodeService[] }>(
      `/api/v1/nodes/${encoded}/services`,
    );
  }

  async listTenantNodeServices(params: {
    tenantId: string;
    query?: string;
    targetScope?: "all" | "server" | "endpoint" | "unknown";
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<TenantNodeService>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.query?.trim()) search.set("q", params.query.trim());
    if (params.targetScope && params.targetScope !== "all")
      search.set("target_scope", params.targetScope);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined) search.set("offset", String(params.offset));
    const response = await this.request<RawPaginatedResponse<TenantNodeService>>(
      `/api/v1/node-services?${search.toString()}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listNodePackages(nodeId: string): Promise<{ data: NodePackage[]; assessment?: NodeAssessment | null; patch_verifications?: PatchVerification[] | null; update_candidates?: UpdateCandidate[] | null; patch_health?: PatchHealthEvidence | null }> {
    const encoded = encodeURIComponent(nodeId);
    return this.request<{ data: NodePackage[]; assessment?: NodeAssessment | null; patch_verifications?: PatchVerification[] | null; update_candidates?: UpdateCandidate[] | null; patch_health?: PatchHealthEvidence | null }>(
      `/api/v1/nodes/${encoded}/packages`,
    );
  }

  async getAIConfig(tenantId: string): Promise<AIConfigResponse> {
    return this.request<AIConfigResponse>(
      `/api/v1/ai/config?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async updateAIConfig(tenantId: string, payload: AIConfigPut): Promise<void> {
    await this.request<void>(
      `/api/v1/ai/config?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    );
  }

  async testAIConfig(
    tenantId: string,
  ): Promise<{ ok: boolean; reply?: string; error?: string }> {
    return this.request<{ ok: boolean; reply?: string; error?: string }>(
      `/api/v1/ai/test?tenant_id=${encodeURIComponent(tenantId)}`,
      { method: "POST" },
    );
  }

  async askAI(tenantId: string, question: string): Promise<AIAskResponse> {
    return this.request<AIAskResponse>(
      `/api/v1/ai/ask?tenant_id=${encodeURIComponent(tenantId)}`,
      { method: "POST", body: JSON.stringify({ question }) },
    );
  }

  async listSOCCases(params: ListSOCCasesParams = {}): Promise<PaginatedResponse<SOCCase>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.status?.trim()) search.set("status", params.status.trim());
    if (params.severity?.trim()) search.set("severity", params.severity.trim());
    if (params.triggerType?.trim())
      search.set("trigger_type", params.triggerType.trim());
    if (params.triggerEventType?.trim())
      search.set("trigger_event_type", params.triggerEventType.trim());
    if (params.nodeId?.trim()) search.set("node_id", params.nodeId.trim());
    if (params.search?.trim()) search.set("q", params.search.trim());
    if (params.since?.trim()) search.set("since", params.since.trim());
    if (params.until?.trim()) search.set("until", params.until.trim());
    if (params.sortBy?.trim()) search.set("sort_by", params.sortBy.trim());
    if (params.sortOrder?.trim()) search.set("sort_order", params.sortOrder.trim());
    if (params.includeNotes) search.set("include_notes", "true");
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const qs = search.toString();
    const response = await this.request<RawPaginatedResponse<SOCCase>>(
      `/api/v1/soc/cases${qs ? `?${qs}` : ""}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getTeamMetrics(
    tenantId: string,
    params: { days?: number } = {},
  ): Promise<TeamMetricsResponse> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    if (params.days) search.set('days', params.days.toString());
    return this.request<TeamMetricsResponse>(`/api/v1/team/metrics?${search.toString()}`);
  }

  async getTeamTrends(
    tenantId: string,
    params: { days?: number; bucket?: 'day' | 'week' | 'month' } = {},
  ): Promise<TeamTrendsResponse> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    if (params.days) search.set('days', params.days.toString());
    if (params.bucket) search.set('bucket', params.bucket);
    return this.request<TeamTrendsResponse>(`/api/v1/team/trends?${search.toString()}`);
  }

  async getTeamActivity(
    tenantId: string,
    params: {
      days?: number;
      analystId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<TeamActivityItem>> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    if (params.days) search.set('days', params.days.toString());
    if (params.analystId?.trim()) search.set('analyst_id', params.analystId.trim());
    if (typeof params.limit === 'number') search.set('limit', params.limit.toString());
    if (typeof params.offset === 'number') search.set('offset', params.offset.toString());
    const response = await this.request<RawPaginatedResponse<TeamActivityItem>>(
      `/api/v1/team/activity?${search.toString()}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getTeamCoverageGaps(tenantId: string): Promise<TeamCoverageGaps> {
    return this.request<TeamCoverageGaps>(`/api/v1/team/gaps?tenant_id=${encodeURIComponent(tenantId)}`);
  }

  async getSOCCase(caseId: string, tenantId?: string | null): Promise<SOCCase> {
    const search = new URLSearchParams();
    if (tenantId) search.set('tenant_id', tenantId);
    const qs = search.toString();
    return this.request<SOCCase>(`/api/v1/soc/cases/${encodeURIComponent(caseId)}${qs ? `?${qs}` : ''}`);
  }

  async createSOCCaseFromAlert(tenantId: string, payload: { alert_id: string; summary?: string }): Promise<SOCCase> {
    return this.request<SOCCase>(
      `/api/v1/soc/cases?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  async addSOCCaseNote(caseId: string, tenantId: string, payload: { note: string; citations?: string[]; mentions?: string[] }): Promise<SOCCaseNote> {
    return this.request<SOCCaseNote>(
      `/api/v1/soc/cases/${encodeURIComponent(caseId)}/notes?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  async assignSOCCase(
    caseId: string,
    tenantId: string,
    payload: { assignee_id: string | null },
  ): Promise<SOCCase> {
    return this.request<SOCCase>(
      `/api/v1/soc/cases/${encodeURIComponent(caseId)}/assign?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  async getTeamUsers(tenantId: string, query = ''): Promise<TeamUser[]> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    if (query.trim()) search.set('q', query.trim());
    const response = await this.request<{ users: TeamUser[] }>(
      `/api/v1/team/users?${search.toString()}`,
    );
    return response.users;
  }

  async listNotifications(
    tenantId: string,
    params: { unreadOnly?: boolean; limit?: number; offset?: number } = {},
  ): Promise<PaginatedResponse<Notification>> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    if (params.unreadOnly) search.set('unread_only', 'true');
    if (typeof params.limit === 'number') search.set('limit', params.limit.toString());
    if (typeof params.offset === 'number') search.set('offset', params.offset.toString());
    const response = await this.request<RawPaginatedResponse<Notification>>(
      `/api/v1/notifications?${search.toString()}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getUnreadNotificationsCount(tenantId: string): Promise<number> {
    const response = await this.request<{ unread: number }>(
      `/api/v1/notifications/unread-count?tenant_id=${encodeURIComponent(tenantId)}`,
    );
    return response.unread;
  }

  async markNotificationRead(
    notificationId: string,
    tenantId: string,
  ): Promise<{ read: boolean }> {
    return this.request<{ read: boolean }>(
      `/api/v1/notifications/${encodeURIComponent(notificationId)}/read?tenant_id=${encodeURIComponent(tenantId)}`,
      { method: 'POST' },
    );
  }

  async markAllNotificationsRead(
    tenantId: string,
  ): Promise<{ marked_read: boolean }> {
    return this.request<{ marked_read: boolean }>(
      `/api/v1/notifications/read-all?tenant_id=${encodeURIComponent(tenantId)}`,
      { method: 'POST' },
    );
  }

  async exportSOCCase(caseId: string, tenantId: string): Promise<SOCCaseExport> {
    return this.request<SOCCaseExport>(
      `/api/v1/soc/cases/${encodeURIComponent(caseId)}/export?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async getKnowledgeGraphMarkdown(tenantId: string): Promise<string> {
    const encoded = encodeURIComponent(tenantId);
    const resp = await fetch(
      `${this.baseUrl}/api/v1/knowledge-graph/${encoded}.md`,
      {
        headers: this.token ? { Authorization: `Bearer ${this.token}` } : {},
        credentials: "include",
      },
    );
    if (!resp.ok) {
      throw new Error(`knowledge graph fetch failed: ${resp.status}`);
    }
    return resp.text();
  }

  async listAtRiskNodes(tenantId?: string): Promise<AtRiskFleetResponse> {
    const search = new URLSearchParams();
    if (tenantId) {
      search.set("tenant_id", tenantId);
    }
    const suffix = search.toString() ? `?${search.toString()}` : "";
    return this.request<AtRiskFleetResponse>(`/api/v1/health/at-risk${suffix}`);
  }

  async listUsers(
    params: ListUsersParams = {},
  ): Promise<PaginatedResponse<User>> {
    const search = new URLSearchParams();
    if (typeof params.limit === "number") {
      search.set("limit", params.limit.toString());
    }
    if (typeof params.offset === "number") {
      search.set("offset", params.offset.toString());
    }
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<User>>(
      `/api/v1/users${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async migrateAuthenticationIdentity(userID: string, body: {expected_revision: string; authority: string; subject: string; reason: string; preserve_as_administrator: boolean}): Promise<GlobalRoleSourceEvidence> {
    return this.request<GlobalRoleSourceEvidence>(`/api/v1/users/${encodeURIComponent(userID)}/authentication-migration`, {method:'POST',body:JSON.stringify(body)});
  }

  async previewDirectoryMigration(userID: string): Promise<{email: string; revision: string; identity_key: string; directory_dn: string}> {
    return this.request(`/api/v1/users/${encodeURIComponent(userID)}/directory-migration`);
  }

  async applyDirectoryMigration(userID: string, body: {expected_revision: string; expected_identity_key: string; reason: string; preserve_existing_grants: boolean}): Promise<{migrated: boolean; detail: string}> {
    return this.request(`/api/v1/users/${encodeURIComponent(userID)}/directory-migration`, {method:'POST',body:JSON.stringify(body)});
  }

  async getGlobalRoleSources(userID: string): Promise<GlobalRoleSourceEvidence> {
    return this.request<GlobalRoleSourceEvidence>(`/api/v1/users/${encodeURIComponent(userID)}/role-sources`);
  }

  async changeAdministratorRoleSource(userID: string, body: {assignment_id: string; expected_revision: string; reason: string; action: 'set_expiry' | 'revoke'; expires_at?: string}): Promise<GlobalRoleSourceEvidence> {
    return this.request<GlobalRoleSourceEvidence>(`/api/v1/users/${encodeURIComponent(userID)}/role-sources`, {method: 'POST', body: JSON.stringify(body)});
  }

  async reviewGlobalRoleSource(userID: string, body: {assignment_id: string; expected_revision: string; reason: string}): Promise<GlobalRoleSourceEvidence> {
    return this.request<GlobalRoleSourceEvidence>(`/api/v1/users/${encodeURIComponent(userID)}/role-sources`, {method: 'POST', body: JSON.stringify(body)});
  }

  async getUser(userID: string): Promise<User> {
    const encoded = encodeURIComponent(userID);
    return this.request<User>(`/api/v1/users/${encoded}`);
  }

  async updateUserRoles(
    userID: string,
    payload: UpdateUserRolesPayload,
  ): Promise<User> {
    const encoded = encodeURIComponent(userID);
    return this.request<User>(`/api/v1/users/${encoded}`, {
      method: "PATCH",
      body: JSON.stringify({...payload, role_scope: 'global'}),
    });
  }

  async listRoles(): Promise<Role[]> {
    return this.request<Role[]>("/api/v1/roles");
  }

  async listTemplates(
    params: ListTemplatesParams = {},
  ): Promise<PaginatedResponse<Template>> {
    const search = new URLSearchParams();
    if (params.tenantId) {
      search.set("tenant_id", params.tenantId);
    }
    if (params.provider) {
      search.set("provider", params.provider);
    }
    if (params.namePrefix) {
      search.set("name_prefix", params.namePrefix);
    }
    if (typeof params.includeArchived === "boolean") {
      search.set("include_archived", params.includeArchived ? "true" : "false");
    }
    if (typeof params.limit === "number") {
      search.set("limit", params.limit.toString());
    }
    if (typeof params.offset === "number") {
      search.set("offset", params.offset.toString());
    }
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<Template>>(
      `/api/v1/templates${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async createTemplate(payload: CreateTemplatePayload): Promise<Template> {
    return this.request<Template>("/api/v1/templates", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async getTemplate(templateId: string): Promise<Template> {
    const encoded = encodeURIComponent(templateId);
    return this.request<Template>(`/api/v1/templates/${encoded}`);
  }

  async updateTemplate(
    templateId: string,
    payload: UpdateTemplatePayload,
  ): Promise<Template> {
    const encoded = encodeURIComponent(templateId);
    return this.request<Template>(`/api/v1/templates/${encoded}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  async listTemplateVersions(
    templateId: string,
    params: ListTemplateVersionsParams = {},
  ): Promise<PaginatedResponse<TemplateVersion>> {
    const search = new URLSearchParams();
    if (typeof params.limit === "number") {
      search.set("limit", params.limit.toString());
    }
    if (typeof params.offset === "number") {
      search.set("offset", params.offset.toString());
    }
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const encoded = encodeURIComponent(templateId);
    const response = await this.request<RawPaginatedResponse<TemplateVersion>>(
      `/api/v1/templates/${encoded}/versions${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async createTemplateVersion(
    templateId: string,
    payload: CreateTemplateVersionPayload,
  ): Promise<TemplateVersion> {
    const encoded = encodeURIComponent(templateId);
    return this.request<TemplateVersion>(
      `/api/v1/templates/${encoded}/versions`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async promoteTemplateVersion(
    templateId: string,
    versionNumber: number,
  ): Promise<TemplateVersion> {
    const encoded = encodeURIComponent(templateId);
    return this.request<TemplateVersion>(
      `/api/v1/templates/${encoded}/versions/${versionNumber}/promote`,
      { method: "POST" },
    );
  }

  async listTemplateAssignments(
    templateId: string,
  ): Promise<{ items: TemplateAssignment[]; total: number }> {
    return this.request<{ items: TemplateAssignment[]; total: number }>(
      `/api/v1/templates/${encodeURIComponent(templateId)}/assignments`,
    );
  }

  async createTemplateAssignment(
    templateId: string,
    payload: ScopedAssignmentPayload,
  ): Promise<TemplateAssignment> {
    return this.request<TemplateAssignment>(
      `/api/v1/templates/${encodeURIComponent(templateId)}/assignments`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async deleteTemplateAssignment(
    templateId: string,
    assignmentId: string,
  ): Promise<void> {
    await this.request<void>(
      `/api/v1/templates/${encodeURIComponent(templateId)}/assignments/${encodeURIComponent(assignmentId)}`,
      { method: "DELETE" },
    );
  }

  async listComplianceResults(
    params: ListComplianceResultsParams = {},
  ): Promise<PaginatedResponse<ComplianceResult>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.node_id) search.set("node_id", params.node_id);
    if (params.job_id) search.set("job_id", params.job_id);
    if (params.scan_id) search.set("scan_id", params.scan_id);
    if (params.rule_id) search.set("rule_id", params.rule_id);
    if (typeof params.passed === "boolean")
      search.set("passed", params.passed.toString());
    if (params.severity) search.set("severity", params.severity);
    if (params.framework) search.set("framework", params.framework);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<ComplianceResult>>(
      `/api/v1/compliance/results${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getComplianceSummary(
    params: { tenant_id?: string; node_id?: string } = {},
  ): Promise<ComplianceSummary> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.node_id) search.set("node_id", params.node_id);
    const suffix = search.toString() ? `?${search.toString()}` : "";
    return this.request<ComplianceSummary>(
      `/api/v1/compliance/summary${suffix}`,
    );
  }

  async getComplianceTrends(
    params: ComplianceTrendsParams = {},
  ): Promise<ComplianceTrend[]> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.node_id) search.set("node_id", params.node_id);
    if (typeof params.days === "number")
      search.set("days", params.days.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<{ trends: ComplianceTrend[] }>(
      `/api/v1/compliance/trends${suffix}`,
    );
    return response.trends || [];
  }

  // ── Compliance policies ─────────────────────────────────────────────────────

  async listPolicies(
    params: {
      tenant_id?: string;
      rule_type?: string;
      enabled?: boolean;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<Policy>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.rule_type) search.set("rule_type", params.rule_type);
    if (typeof params.enabled === "boolean")
      search.set("enabled", String(params.enabled));
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    const response = await this.request<RawPaginatedResponse<Policy>>(
      `/api/v1/policies${qs ? `?${qs}` : ""}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async createPolicy(payload: CreatePolicyPayload): Promise<Policy> {
    return this.request<Policy>("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updatePolicy(
    id: string,
    payload: Partial<CreatePolicyPayload> & { archived?: boolean },
  ): Promise<Policy> {
    return this.request<Policy>(`/api/v1/policies/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  async deletePolicy(id: string): Promise<void> {
    await this.request<void>(`/api/v1/policies/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async listPolicyVersions(
    policyId: string,
  ): Promise<PaginatedResponse<PolicyVersion>> {
    const response = await this.request<RawPaginatedResponse<PolicyVersion>>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/versions`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async createPolicyVersion(
    policyId: string,
    payload: CreatePolicyVersionPayload,
  ): Promise<PolicyVersion> {
    return this.request<PolicyVersion>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/versions`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async promotePolicyVersion(policyId: string, version: number): Promise<void> {
    await this.request<void>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/versions/${version}/promote`,
      {
        method: "POST",
      },
    );
  }

  async listPolicyAssignments(
    policyId: string,
  ): Promise<{ items: PolicyAssignment[]; total: number }> {
    return this.request<{ items: PolicyAssignment[]; total: number }>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/assignments`,
    );
  }

  async createPolicyAssignment(
    policyId: string,
    payload: CreatePolicyAssignmentPayload,
  ): Promise<PolicyAssignment> {
    return this.request<PolicyAssignment>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/assignments`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async deletePolicyAssignment(
    policyId: string,
    assignmentId: string,
  ): Promise<void> {
    await this.request<void>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/assignments/${encodeURIComponent(assignmentId)}`,
      { method: "DELETE" },
    );
  }

  async evaluateCompliance(
    payload: ComplianceEvaluatePayload,
  ): Promise<ComplianceEvaluateResponse> {
    return this.request<ComplianceEvaluateResponse>(
      "/api/v1/compliance/evaluate",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  // ── Audit logs ──────────────────────────────────────────────────────────────

  async listAuditLogs(
    params: ListAuditLogsParams = {},
  ): Promise<PaginatedResponse<AuditLog>> {
    const search = new URLSearchParams();
    if (params.scope) search.set("scope", params.scope);
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.actor_type) search.set("actor_type", params.actor_type);
    if (params.action) search.set("action", params.action);
    if (params.resource_type) search.set("resource_type", params.resource_type);
    if (params.resource_id) search.set("resource_id", params.resource_id);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<AuditLog>>(
      `/api/v1/audit${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listTelemetryMetrics(
    params: ListTelemetryMetricsParams = {},
  ): Promise<PaginatedResponse<TelemetryMetric>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.node_id) search.set("node_id", params.node_id);
    if (params.metric_name) search.set("metric_name", params.metric_name);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<TelemetryMetric>>(
      `/api/v1/telemetry/metrics${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listTelemetryLogs(
    params: ListTelemetryLogsParams = {},
  ): Promise<PaginatedResponse<TelemetryLog>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.node_id) search.set("node_id", params.node_id);
    if (params.log_level) search.set("log_level", params.log_level);
    if (params.log_source) search.set("log_source", params.log_source);
    if (params.search) search.set("search", params.search);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<TelemetryLog>>(
      `/api/v1/telemetry/logs${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getNodeTelemetryMetrics(
    nodeId: string,
    params: {
      tenant_id?: string;
      metric_name?: string;
      since?: string;
      until?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<TelemetryMetric>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.metric_name) search.set("metric_name", params.metric_name);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const encoded = encodeURIComponent(nodeId);
    const response = await this.request<RawPaginatedResponse<TelemetryMetric>>(
      `/api/v1/telemetry/nodes/${encoded}/metrics${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listWebhooks(
    params: ListWebhooksParams = {},
  ): Promise<PaginatedResponse<Webhook>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (typeof params.enabled === "boolean")
      search.set("enabled", params.enabled.toString());
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<{
      items: Webhook[];
      total: number;
      limit: number;
      offset: number;
    }>(`/api/v1/webhooks${suffix}`);
    return {
      data: response.items,
      pagination: {
        total: response.total,
        count: response.items.length,
        limit: response.limit,
        offset: response.offset,
        nextOffset:
          response.offset + response.items.length < response.total
            ? response.offset + response.items.length
            : null,
        prevOffset:
          response.offset > 0
            ? Math.max(0, response.offset - response.limit)
            : null,
      },
    };
  }

  async getWebhook(webhookId: string): Promise<Webhook> {
    const encoded = encodeURIComponent(webhookId);
    return this.request<Webhook>(`/api/v1/webhooks/${encoded}`);
  }

  async createWebhook(payload: CreateWebhookPayload): Promise<Webhook> {
    return this.request<Webhook>("/api/v1/webhooks", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updateWebhook(
    webhookId: string,
    payload: UpdateWebhookPayload,
  ): Promise<Webhook> {
    const encoded = encodeURIComponent(webhookId);
    return this.request<Webhook>(`/api/v1/webhooks/${encoded}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  }

  async deleteWebhook(webhookId: string): Promise<void> {
    const encoded = encodeURIComponent(webhookId);
    return this.request<void>(`/api/v1/webhooks/${encoded}`, {
      method: "DELETE",
    });
  }

  async testWebhook(
    webhookId: string,
    payload: { event_type: string; payload?: Record<string, unknown> },
  ): Promise<{
    success: boolean;
    http_status_code?: number;
    response_body?: string;
    error?: string;
  }> {
    const encoded = encodeURIComponent(webhookId);
    return this.request(`/api/v1/webhooks/${encoded}/test`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async listSecretGroups(
    params: ListSecretGroupsParams = {},
  ): Promise<PaginatedResponse<SecretGroup>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<SecretGroup>>(
      `/api/v1/secrets/groups${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getSecretGroup(groupId: string): Promise<SecretGroup> {
    const encoded = encodeURIComponent(groupId);
    return this.request<SecretGroup>(`/api/v1/secrets/groups/${encoded}`);
  }

  async createSecretGroup(
    payload: CreateSecretGroupPayload,
  ): Promise<SecretGroup> {
    return this.request<SecretGroup>("/api/v1/secrets/groups", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async deleteSecretGroup(groupId: string): Promise<void> {
    const encoded = encodeURIComponent(groupId);
    return this.request<void>(`/api/v1/secrets/groups/${encoded}`, {
      method: "DELETE",
    });
  }

  async syncSecretGroup(groupId: string): Promise<void> {
    const encoded = encodeURIComponent(groupId);
    return this.request<void>(`/api/v1/secrets/groups/${encoded}/sync`, {
      method: "POST",
    });
  }

  // ── Fleet enrollment (Sprint 2 Pillar 1.7) ────────────────────────────

  async startFleetEnroll(
    payload: FleetEnrollRequest,
  ): Promise<FleetEnrollResponse> {
    return this.request<FleetEnrollResponse>("/api/v1/fleet/enroll", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async getFleetEnrollStatus(
    jobId: string,
    tenantId: string,
  ): Promise<FleetEnrollStatus> {
    const encoded = encodeURIComponent(jobId);
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return this.request<FleetEnrollStatus>(
      `/api/v1/fleet/enroll/${encoded}?${search.toString()}`,
    );
  }

  async listSecretSyncs(
    groupId: string,
    params: ListSecretSyncsParams = {},
  ): Promise<PaginatedResponse<SecretSync>> {
    const search = new URLSearchParams();
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const encoded = encodeURIComponent(groupId);
    const response = await this.request<RawPaginatedResponse<SecretSync>>(
      `/api/v1/secrets/groups/${encoded}/syncs${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async createEnrollmentToken(
    payload: CreateEnrollmentTokenPayload,
  ): Promise<EnrollmentToken> {
    return this.request<EnrollmentToken>("/api/v1/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async listEnrollmentTokens(
    params: ListEnrollmentTokensParams = {},
  ): Promise<PaginatedResponse<EnrollmentToken>> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    const response = await this.request<RawPaginatedResponse<EnrollmentToken>>(
      `/api/v1/enrollment-tokens${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listProviderCredentials(
    params: {
      tenantId?: string;
      provider?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedItems<ProviderCredential>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.provider) search.set("provider", params.provider);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    return this.request<PaginatedItems<ProviderCredential>>(
      `/api/v1/provider-credentials${suffix}`,
    );
  }

  async createProviderCredential(
    payload: CreateProviderCredentialPayload,
  ): Promise<ProviderCredential> {
    return this.request<ProviderCredential>(`/api/v1/provider-credentials`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async rotateProviderCredential(
    id: string,
    config: Record<string, unknown>,
  ): Promise<ProviderCredential> {
    const encoded = encodeURIComponent(id);
    return this.request<ProviderCredential>(
      `/api/v1/provider-credentials/${encoded}/rotate`,
      {
        method: "POST",
        body: JSON.stringify({ config }),
      },
    );
  }

  async deleteProviderCredential(id: string): Promise<void> {
    const encoded = encodeURIComponent(id);
    await this.request<void>(`/api/v1/provider-credentials/${encoded}`, {
      method: "DELETE",
    });
  }

  async listHypervisorHosts(
    params: {
      tenantId?: string;
      provider?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedItems<HypervisorHost>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.provider) search.set("provider", params.provider);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const suffix = search.toString() ? `?${search.toString()}` : "";
    return this.request<PaginatedItems<HypervisorHost>>(
      `/api/v1/hypervisor-hosts${suffix}`,
    );
  }

  async createHypervisorHost(
    payload: CreateHypervisorHostPayload,
  ): Promise<HypervisorHost> {
    return this.request<HypervisorHost>(`/api/v1/hypervisor-hosts`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async deleteHypervisorHost(id: string): Promise<void> {
    const encoded = encodeURIComponent(id);
    await this.request<void>(`/api/v1/hypervisor-hosts/${encoded}`, {
      method: "DELETE",
    });
  }

  async verifyHypervisorHost(
    id: string,
  ): Promise<HypervisorHostVerifyResponse> {
    const encoded = encodeURIComponent(id);
    return this.request<HypervisorHostVerifyResponse>(
      `/api/v1/hypervisor-hosts/${encoded}/verify`,
      {
        method: "POST",
      },
    );
  }

  async getDashboardOverview(
    tenantId?: string,
    period?: string,
  ): Promise<DashboardOverview> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (period) search.set("period", period);
    const qs = search.toString();
    const path = `/api/v1/dashboard/overview${qs ? `?${qs}` : ""}`;
    return this.request<DashboardOverview>(path);
  }

  async getControlRoomOverview(
    tenantId?: string | null,
    period?: string,
  ): Promise<ControlRoomOverview> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (period) search.set("period", period);
    const qs = search.toString();
    return this.request<ControlRoomOverview>(
      `/api/v1/control-room/overview${qs ? `?${qs}` : ""}`,
    );
  }

  async getControlRoomExecutiveOverview(
    tenantId?: string | null,
    period?: string,
  ): Promise<ControlRoomExecutiveOverview> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (period) search.set("period", period);
    const qs = search.toString();
    return this.request<ControlRoomExecutiveOverview>(
      `/api/v1/control-room/executive-overview${qs ? `?${qs}` : ""}`,
    );
  }

  async getCoverageMatrix(
    params: CoverageMatrixParams = {},
  ): Promise<CoverageMatrixResponse> {
    const search = new URLSearchParams();
    if (params.tenant_id) search.set("tenant_id", params.tenant_id);
    if (params.domain) search.set("domain", params.domain);
    const qs = search.toString();
    const raw = await this.request<RawCoverageMatrixResponse>(
      `/api/v1/coverage/matrix${qs ? `?${qs}` : ""}`,
    );
    return normalizeCoverageMatrixResponse(raw);
  }

  // ---- Executive Risk Dashboard Metrics -------------------------------------------
  async getRiskScore(tenantId?: string): Promise<RiskScore> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    const qs = search.toString();
    return this.request<RiskScore>(
      `/api/v1/metrics/risk-score${qs ? `?${qs}` : ""}`,
    );
  }

  async getMTTDMetrics(
    tenantId?: string,
    severity?: string,
    days?: number,
  ): Promise<MTTDMetrics> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (severity) search.set("severity", severity);
    if (days) search.set("days", String(days));
    const qs = search.toString();
    return this.request<MTTDMetrics>(
      `/api/v1/metrics/mttd${qs ? `?${qs}` : ""}`,
    );
  }

  async getMTTRMetrics(
    tenantId?: string,
    severity?: string,
    days?: number,
  ): Promise<MTTRMetrics> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (severity) search.set("severity", severity);
    if (days) search.set("days", String(days));
    const qs = search.toString();
    return this.request<MTTRMetrics>(
      `/api/v1/metrics/mttr${qs ? `?${qs}` : ""}`,
    );
  }

  async getRemediationVelocity(
    tenantId?: string,
    period?: number,
  ): Promise<RemediationVelocity> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (period) search.set("period", String(period));
    const qs = search.toString();
    return this.request<RemediationVelocity>(
      `/api/v1/metrics/remediation-velocity${qs ? `?${qs}` : ""}`,
    );
  }

  async getFindingsAging(
    tenantId?: string,
    severity?: string,
  ): Promise<FindingAging> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    if (severity) search.set("severity", severity);
    const qs = search.toString();
    return this.request<FindingAging>(
      `/api/v1/metrics/findings-aging${qs ? `?${qs}` : ""}`,
    );
  }

  // ── Dashboard / metric history ─────────────────────────────────────────
  async getRiskScoreHistory(
    tenantId?: string,
    days = 90,
  ): Promise<RiskScoreHistory> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    search.set("days", String(days));
    return this.request<RiskScoreHistory>(
      `/api/v1/dashboard/metrics/risk-score/history?${search.toString()}`,
    );
  }

  async getRemediationVelocityHistory(
    tenantId?: string,
    days = 90,
  ): Promise<RemediationVelocityHistory> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    search.set("days", String(days));
    return this.request<RemediationVelocityHistory>(
      `/api/v1/dashboard/metrics/remediation-velocity/history?${search.toString()}`,
    );
  }

  async getComplianceByFramework(
    tenantId?: string,
  ): Promise<ComplianceByFramework> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    const qs = search.toString();
    return this.request<ComplianceByFramework>(
      `/api/v1/dashboard/metrics/compliance/by-framework${qs ? `?${qs}` : ""}`,
    );
  }

  // ── Admin endpoints ────────────────────────────────────────────────────
  async getAdminSelfHealth(): Promise<AdminSelfHealth> {
    return this.request<AdminSelfHealth>("/api/v1/admin/self-health");
  }

  async getAdminIngestThroughput(
    stream = "events",
    interval = "1m",
    period = "1h",
  ): Promise<AdminIngestThroughput> {
    const search = new URLSearchParams();
    search.set("stream", stream);
    search.set("interval", interval);
    search.set("period", period);
    return this.request<AdminIngestThroughput>(
      `/api/v1/admin/ingest/throughput?${search.toString()}`,
    );
  }

  async getAdminTenantsActivity(period = "24h"): Promise<AdminTenantsActivity> {
    const search = new URLSearchParams();
    search.set("period", period);
    return this.request<AdminTenantsActivity>(
      `/api/v1/admin/tenants/activity?${search.toString()}`,
    );
  }

  async getAdminSLO(): Promise<AdminSLO> {
    return this.request<AdminSLO>("/api/v1/admin/slo");
  }

  async getAdminCapacity(): Promise<AdminCapacity> {
    return this.request<AdminCapacity>("/api/v1/admin/capacity");
  }

  // ── Investigate / search ───────────────────────────────────────────────
  async investigateSearch(params: {
    q: string;
    tenantId?: string | null;
    types?: string[];
    since?: string;
    until?: string;
    cursor?: string;
    limit?: number;
  }): Promise<InvestigateSearchResult> {
    const search = new URLSearchParams();
    search.set("q", params.q);
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.types?.length) search.set("types", params.types.join(","));
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (params.cursor) search.set("cursor", params.cursor);
    if (params.limit) search.set("limit", String(params.limit));
    return this.request<InvestigateSearchResult>(
      `/api/v1/search?${search.toString()}`,
    );
  }

  async getEntity(
    type: string,
    id: string,
    params: { tenantId?: string | null } = {},
  ): Promise<EntityDetail> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const qs = search.toString();
    return this.request<EntityDetail>(
      `/api/v1/entities/${type}/${encodeURIComponent(id)}${qs ? `?${qs}` : ""}`,
    );
  }

  async getEntityLifecycle(
    type: string,
    id: string,
    params: {
      tenantId?: string | null;
      since?: string;
      until?: string;
      sources?: string[];
      cursor?: string;
      limit?: number;
    } = {},
  ): Promise<EntityLifecycle> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (params.sources?.length) search.set("sources", params.sources.join(","));
    if (params.cursor) search.set("cursor", params.cursor);
    if (params.limit) search.set("limit", String(params.limit));
    const qs = search.toString();
    return this.request<EntityLifecycle>(
      `/api/v1/entities/${type}/${encodeURIComponent(id)}/lifecycle${qs ? `?${qs}` : ""}`,
    );
  }

  async buildInvestigationTimeline(params: {
    tenantId?: string | null;
    correlationId?: string;
    nodeId?: string;
    connId?: string;
    entityType?: string;
    entityId?: string;
    since?: string;
    until?: string;
    limit?: number;
  }): Promise<InvestigationTimelineResult> {
    return this.request<InvestigationTimelineResult>("/api/v1/timelines/build", {
      method: "POST",
      body: JSON.stringify({
        tenant_id: params.tenantId,
        correlation_id: params.correlationId,
        node_id: params.nodeId,
        conn_id: params.connId,
        entity_type: params.entityType,
        entity_id: params.entityId,
        since: params.since,
        until: params.until,
        limit: params.limit,
      }),
    });
  }

  async getEntityRelated(
    type: string,
    id: string,
    params: { tenantId?: string | null } = {},
  ): Promise<EntityRelated> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const qs = search.toString();
    return this.request<EntityRelated>(
      `/api/v1/entities/${type}/${encodeURIComponent(id)}/related${qs ? `?${qs}` : ""}`,
    );
  }

  async enrichIp(
    addr: string,
    tenantId?: string | null,
  ): Promise<IpEnrichment> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    const qs = search.toString();
    return this.request<IpEnrichment>(
      `/api/v1/entities/ip/${encodeURIComponent(addr)}/enrich${qs ? `?${qs}` : ""}`,
    );
  }

  async listSavedSearches(
    params: { tenantId?: string | null } = {},
  ): Promise<{ items: SavedSearch[] }> {
    // Backend returns PaginatedResponse { data: [...] } but consumers expect { items: [...] }.
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const qs = search.toString();
    const resp = await this.request<PaginatedResponse<SavedSearch>>(
      `/api/v1/saved-searches${qs ? `?${qs}` : ""}`,
    );
    return { items: resp.data ?? [] };
  }

  async createSavedSearch(
    payload: SavedSearchInput,
    params: { tenantId?: string | null } = {},
  ): Promise<SavedSearch> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const qs = search.toString();
    return this.request<SavedSearch>(
      `/api/v1/saved-searches${qs ? `?${qs}` : ""}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async deleteSavedSearch(id: string): Promise<void> {
    await this.request<unknown>(
      `/api/v1/saved-searches/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  async addEntityTag(
    type: string,
    id: string,
    tag: string,
    params: { tenantId?: string | null } = {},
  ): Promise<void> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const qs = search.toString();
    await this.request<unknown>(
      `/api/v1/entities/${type}/${encodeURIComponent(id)}/tags${qs ? `?${qs}` : ""}`,
      {
        method: "POST",
        body: JSON.stringify({ tag }),
      },
    );
  }

  async entityAction(
    type: string,
    id: string,
    payload: {
      action: "block" | "allow" | "quarantine";
      reason?: string;
      ttl?: number;
      scope?: "fleet" | "affected";
    },
    params: { tenantId?: string | null } = {},
  ): Promise<EntityActionResponse> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const qs = search.toString();
    return this.request<EntityActionResponse>(
      `/api/v1/entities/${type}/${encodeURIComponent(id)}/actions${qs ? `?${qs}` : ""}`,
      { method: "POST", body: JSON.stringify(payload) },
    );
  }

  async getIPBehaviorOverview(params: {
    tenantId: string;
    since?: string;
  }): Promise<IPBehaviorOverview> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    return this.request<IPBehaviorOverview>(
      `/api/v1/ip-behavior/overview?${search.toString()}`,
    );
  }

  async listIPBehaviorCountries(params: {
    tenantId: string;
    since?: string;
  }): Promise<{ countries: IPBehaviorCountrySummary[]; since: string }> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    return this.request<{
      countries: IPBehaviorCountrySummary[];
      since: string;
    }>(`/api/v1/ip-behavior/countries?${search.toString()}`);
  }

  async getIPBehaviorCountryDetail(params: {
    tenantId: string;
    code: string;
    since?: string;
  }): Promise<IPBehaviorCountrySummary> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    return this.request<IPBehaviorCountrySummary>(
      `/api/v1/ip-behavior/countries/${encodeURIComponent(params.code)}?${search.toString()}`,
    );
  }

  async getIPBehaviorIPProfile(params: {
    tenantId: string;
    ip: string;
    since?: string;
  }): Promise<IPBehaviorIPProfile> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    return this.request<IPBehaviorIPProfile>(
      `/api/v1/ip-behavior/ips/${encodeURIComponent(params.ip)}?${search.toString()}`,
    );
  }

  async listIPBehaviorBaselines(params: {
    tenantId: string;
    dimension?: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<IPBehaviorBaseline>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.dimension) search.set("dimension", params.dimension);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    return this.request<PaginatedResponse<IPBehaviorBaseline>>(
      `/api/v1/ip-behavior/baselines?${search.toString()}`,
    );
  }

  async createBlockProposal(payload: {
    tenant_id: string;
    ip_cidr: string;
    reason: string;
    score?: number;
    ttl_seconds?: number;
    scope?: string;
    target_type?: string;
    target_id?: string;
    server_group?: string;
    app?: string;
    vhost?: string;
    enforcement?: string;
    finding_id?: string;
    protected_override?: boolean;
    protected_override_reason?: string;
  }): Promise<IPBlockProposal> {
    return this.request<IPBlockProposal>("/api/v1/network/block-proposals", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async createASNBlockProposals(payload: {
    tenant_id: string;
    asn: string;
    since?: string;
    limit?: number;
    reason: string;
    score?: number;
    ttl_seconds?: number;
    scope?: string;
    target_type?: string;
    server_group?: string;
    app?: string;
    vhost?: string;
    enforcement?: string;
    protected_override?: boolean;
    protected_override_reason?: string;
  }): Promise<ASNBlockProposalsResponse> {
    return this.request<ASNBlockProposalsResponse>(
      "/api/v1/network/block-proposals/asn",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async listBlockProposals(params: {
    tenantId: string;
    status?: string;
    ipCidr?: string;
    serverGroup?: string;
    app?: string;
    vhost?: string;
    findingId?: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<IPBlockProposal>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.status) search.set("status", params.status);
    if (params.ipCidr) search.set("ip_cidr", params.ipCidr);
    if (params.serverGroup) search.set("server_group", params.serverGroup);
    if (params.app) search.set("app", params.app);
    if (params.vhost) search.set("vhost", params.vhost);
    if (params.findingId) search.set("finding_id", params.findingId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    return this.request<PaginatedResponse<IPBlockProposal>>(
      `/api/v1/network/block-proposals?${search.toString()}`,
    );
  }

  async approveBlockProposal(id: string, reason: string): Promise<IPBlockProposal> {
    return this.request<IPBlockProposal>(
      `/api/v1/network/block-proposals/${encodeURIComponent(id)}/approve`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    );
  }

  async promoteBlockProposal(id: string): Promise<IPBlockProposal> {
    return this.request<IPBlockProposal>(
      `/api/v1/network/block-proposals/${encodeURIComponent(id)}/promote`,
      {
        method: "POST",
      },
    );
  }

  async rejectBlockProposal(
    id: string,
    reason?: string,
  ): Promise<IPBlockProposal> {
    return this.request<IPBlockProposal>(
      `/api/v1/network/block-proposals/${encodeURIComponent(id)}/reject`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    );
  }

  async rollbackBlockProposal(
    id: string,
    reason?: string,
  ): Promise<IPBlockProposal> {
    return this.request<IPBlockProposal>(
      `/api/v1/network/block-proposals/${encodeURIComponent(id)}/rollback`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    );
  }

  async listWebserverInstances(params: {
    tenantId: string;
    nodeId?: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<WebserverInstance>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.nodeId) search.set("node_id", params.nodeId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    return this.request<PaginatedResponse<WebserverInstance>>(
      `/api/v1/webservers?${search.toString()}`,
    );
  }

  async createWebserverInventoryScan(
    payload: WebserverConfigActionPayload,
  ): Promise<WebserverConfigActionResponse> {
    return this.request<WebserverConfigActionResponse>(
      "/api/v1/webservers/inventory",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async planWebserverConfig(
    instanceId: string,
    payload: WebserverConfigActionPayload,
  ): Promise<WebserverConfigActionResponse> {
    return this.request<WebserverConfigActionResponse>(
      `/api/v1/webservers/${encodeURIComponent(instanceId)}/config/plan`,
      { method: "POST", body: JSON.stringify(payload) },
    );
  }

  async applyWebserverConfig(
    instanceId: string,
    payload: WebserverConfigActionPayload,
  ): Promise<WebserverConfigActionResponse> {
    return this.request<WebserverConfigActionResponse>(
      `/api/v1/webservers/${encodeURIComponent(instanceId)}/config/apply`,
      { method: "POST", body: JSON.stringify(payload) },
    );
  }

  async rollbackWebserverConfig(
    instanceId: string,
    payload: WebserverConfigActionPayload,
  ): Promise<WebserverConfigActionResponse> {
    return this.request<WebserverConfigActionResponse>(
      `/api/v1/webservers/${encodeURIComponent(instanceId)}/config/rollback`,
      { method: "POST", body: JSON.stringify(payload) },
    );
  }

  async listWebserverConfigActions(params: {
    tenantId: string;
    instanceId: string;
    limit?: number;
  }): Promise<PaginatedResponse<WebserverConfigActionHistory>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    return this.request<PaginatedResponse<WebserverConfigActionHistory>>(
      `/api/v1/webservers/${encodeURIComponent(params.instanceId)}/config/actions?${search.toString()}`,
    );
  }

  async listWebserverConfigReceipts(params: {
    tenantId: string;
    instanceId: string;
    limit?: number;
  }): Promise<PaginatedResponse<WebserverConfigReceipt>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    return this.request<PaginatedResponse<WebserverConfigReceipt>>(
      `/api/v1/webservers/${encodeURIComponent(params.instanceId)}/config/receipts?${search.toString()}`,
    );
  }

  async listActiveBlocks(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
    includeRemoved?: boolean;
  }): Promise<{ blocks: ActiveBlock[]; generated_at: string }> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    if (params.includeRemoved) search.set("include_removed", "true");
    return this.request<{ blocks: ActiveBlock[]; generated_at: string }>(
      `/api/v1/network/active-blocks?${search.toString()}`,
    );
  }

  async getIPBlockStatus(ip: string, tenantId: string): Promise<IPBlockStatus> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    return this.request<IPBlockStatus>(
      `/api/v1/entities/ip/${encodeURIComponent(ip)}/block-status?${search.toString()}`,
    );
  }

  async listBlockNodes(
    entityActionId: string,
  ): Promise<{ rules: NodeFirewallRule[] }> {
    return this.request<{ rules: NodeFirewallRule[] }>(
      `/api/v1/network/blocks/${encodeURIComponent(entityActionId)}/nodes`,
    );
  }

  async getPatchSummary(tenantId?: string): Promise<PatchDeploymentSummary> {
    const search = new URLSearchParams();
    if (tenantId) search.set("tenant_id", tenantId);
    const query = search.toString();
    return this.request<PatchDeploymentSummary>(
      `/api/v1/patch/summary${query ? `?${query}` : ""}`,
    );
  }

  async getPatchOrganizationPolicy(tenantId:string):Promise<OrganizationPolicyResponse>{return this.request(`/api/v1/patch/organization-policy?tenant_id=${encodeURIComponent(tenantId)}`);}
  async getTenantRoleControls(tenantId:string):Promise<TenantRoleResponse>{return this.request(`/api/v1/tenant-role-controls?tenant_id=${encodeURIComponent(tenantId)}`);}
  async saveTenantRoleControl(tenantId:string,change:TenantRoleChange):Promise<{saved:boolean;global_assignments_changed:false}>{return this.request(`/api/v1/tenant-role-controls?tenant_id=${encodeURIComponent(tenantId)}`,{method:'POST',body:JSON.stringify(change)});}
  async savePatchOrganizationPolicy(tenantId:string,expectedRevision:number,action:string,policy:OrganizationPolicy):Promise<OrganizationPolicyRecord>{return this.request(`/api/v1/patch/organization-policy?tenant_id=${encodeURIComponent(tenantId)}`,{method:'POST',body:JSON.stringify({expected_revision:expectedRevision,action,policy})});}
  async getPatchReviews(tenantId:string,exportEvidence=false,page?:{cursor?:string;historyCursor?:number;limit?:number}):Promise<PatchReviewResponse>{
    const query=new URLSearchParams({tenant_id:tenantId});if(exportEvidence)query.set('action','export');if(page?.cursor)query.set('cursor',page.cursor);if(page?.historyCursor)query.set('history_cursor',String(page.historyCursor));if(page?.limit)query.set('limit',String(page.limit));
    return this.request(`/api/v1/patch/reviews?${query}`);
  }
  async downloadPatchReviewEvidence(tenantId:string):Promise<DownloadedFile>{return this.download(`/api/v1/patch/reviews?tenant_id=${encodeURIComponent(tenantId)}&action=export`);}
  async getPatchReviewOperations(tenantId:string):Promise<PatchOperationsResponse>{return this.request(`/api/v1/patch/review-operations?tenant_id=${encodeURIComponent(tenantId)}`);}
	async getPatchAutomationRuns(tenantId:string):Promise<{runs:import('@/features/patch-management/operationsTypes').PatchAutomationRun[];limit:number}>{return this.request(`/api/v1/patch/automation-runs?tenant_id=${encodeURIComponent(tenantId)}`);}
	async checkPatchAutomationReadiness(tenantId:string,nodeId:string):Promise<{ready:boolean;reason:string;installation_authorized:false}>{return this.request(`/api/v1/patch/automation-runs?tenant_id=${encodeURIComponent(tenantId)}&action=readiness`,{method:'POST',body:JSON.stringify({node_id:nodeId})});}
	async schedulePatchAutomation(tenantId:string,approvalId:string,revision:number,notBefore:string):Promise<import('@/features/patch-management/operationsTypes').PatchAutomationRun>{return this.request(`/api/v1/patch/automation-runs?tenant_id=${encodeURIComponent(tenantId)}&action=schedule`,{method:'POST',body:JSON.stringify({approval_id:approvalId,revision,not_before:notBefore})});}
	async cancelPatchAutomation(tenantId:string,runId:string):Promise<{cancelled:boolean}>{return this.request(`/api/v1/patch/automation-runs?tenant_id=${encodeURIComponent(tenantId)}&action=cancel`,{method:'POST',body:JSON.stringify({run_id:runId})});}
  async savePatchReviewOperations(tenantId:string,expectedRevision:number,policy:PatchReviewOperationsPolicy):Promise<PatchOperationsResponse['operations']>{return this.request(`/api/v1/patch/review-operations?tenant_id=${encodeURIComponent(tenantId)}`,{method:'PUT',body:JSON.stringify({expected_revision:expectedRevision,policy})});}
  async previewPatchReviewRetention(tenantId:string):Promise<PatchRetentionPreview>{return this.request(`/api/v1/patch/review-operations?tenant_id=${encodeURIComponent(tenantId)}&action=retention_preview`,{method:'POST',body:'{}'});}
  async purgePatchReviewRetention(tenantId:string,preview:PatchRetentionPreview,archiveId:string,destination:string):Promise<{deleted:number}>{return this.request(`/api/v1/patch/review-operations?tenant_id=${encodeURIComponent(tenantId)}&action=retention_purge`,{method:'POST',body:JSON.stringify({revision:preview.revision,cutoff:preview.cutoff,sha256:preview.sha256,archive_id:archiveId,archive_destination:destination,verified_archive:true})});}
  async checkPatchReviewEscalations(tenantId:string):Promise<{delivered:number;channel:string}>{return this.request(`/api/v1/patch/review-operations?tenant_id=${encodeURIComponent(tenantId)}&action=escalation_check`,{method:'POST',body:'{}'});}
  async savePatchReviewPolicy(tenantId:string,expectedRevision:number,policy:PatchReviewPolicy):Promise<PatchReviewPolicyRecord>{
    return this.request(`/api/v1/patch/reviews?tenant_id=${encodeURIComponent(tenantId)}`,{method:'PUT',body:JSON.stringify({expected_revision:expectedRevision,policy})});
  }
  async simulatePatchPriority(tenantId:string,input:PatchPriorityInput):Promise<{simulation:true;decision:PatchPriorityDecision}>{
    return this.request(`/api/v1/patch/reviews?tenant_id=${encodeURIComponent(tenantId)}&action=simulate`,{method:'POST',body:JSON.stringify(input)});
  }
  async savePatchFindingReview(tenantId:string,findingId:string,expectedRevision:number,tracking:PatchFindingTracking):Promise<unknown>{
    return this.request(`/api/v1/patch/reviews?tenant_id=${encodeURIComponent(tenantId)}&action=tracking`,{method:'POST',body:JSON.stringify({finding_id:findingId,expected_revision:expectedRevision,tracking})});
  }

  async listPatchDeployments(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
  }): Promise<{ deployments: PatchDeployment[]; generated_at: string }> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    return this.request<{
      deployments: PatchDeployment[];
      generated_at: string;
    }>(`/api/v1/patch/deployments?${search.toString()}`);
  }

  async createPatchDeployment(payload: {
 online_plan?:ExactOnlinePlan;
	 published_offline_plan_sha256?: string;
	 offline_content?: OfflinePatchContent;
    tenant_id: string;
    node_ids?: string[];
    mode?: "direct" | "proxy" | "airgapped" | "auto";
    reason?: string;
    package_allowlist?: string[];
    post_patch_rescan?: boolean;
  }): Promise<PatchDeployResponse> {
    return this.request<PatchDeployResponse>("/api/v1/patch/deployments", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  // ── Patch approvals (PR #65 c1-patch-approval-gate) ────────────────────
  async listPatchApprovals(
    params: {
      status?: "pending" | "approved" | "denied" | "expired";
      tenantId?: string;
      deploymentId?: string;
      nodeId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<PatchApproval>> {
    const search = new URLSearchParams();
    if (params.status) search.set("status", params.status);
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.deploymentId) search.set("deployment_id", params.deploymentId);
    if (params.nodeId) search.set("node_id", params.nodeId);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const query = search.toString();
    const suffix = query ? `?${query}` : "";
    const response = await this.request<RawPaginatedResponse<PatchApproval>>(
      `/api/v1/patch/approvals${suffix}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async approvePatchApproval(id: string): Promise<PatchApproval> {
    return this.request<PatchApproval>(
      `/api/v1/patch/approvals/${encodeURIComponent(id)}/approve`,
      { method: "POST" },
    );
  }

  async denyPatchApproval(id: string): Promise<PatchApproval> {
    return this.request<PatchApproval>(
      `/api/v1/patch/approvals/${encodeURIComponent(id)}/deny`,
      { method: "POST" },
    );
  }

  async listPatchDeploymentNodes(
    deploymentId: string,
  ): Promise<{ rows: NodePatchState[] }> {
    return this.request<{ rows: NodePatchState[] }>(
      `/api/v1/patch/deployments/${encodeURIComponent(deploymentId)}/nodes`,
    );
  }

  // ── Patch config (per-node mode) ───────────────────────────────────────
  async getNodePatchConfig(nodeId: string): Promise<NodePatchConfig> {
    return this.request<NodePatchConfig>(
      `/api/v1/patch/config?node_id=${encodeURIComponent(nodeId)}`,
    );
  }

  async getOfflineRepository(nodeId: string): Promise<{repository: ApprovedOfflineRepository | null; repository_path?: string}> {
    return this.request(`/api/v1/patch/offline/repository?node_id=${encodeURIComponent(nodeId)}`);
  }

  async saveOfflineRepository(nodeId: string, repository: ApprovedOfflineRepository): Promise<{repository: ApprovedOfflineRepository; repository_path: string}> {
    return this.request('/api/v1/patch/offline/repository', {method: 'PUT', body: JSON.stringify({node_id: nodeId, repository})});
  }

  async prepareOnlinePlan(nodeId:string,mode:'direct'|'proxy',packages:string[]):Promise<OfflinePreparationStatus>{
 return this.request('/api/v1/patch/online/prepare',{method:'POST',body:JSON.stringify({node_id:nodeId,mode,packages})});
 }
 async getOnlinePreparation(nodeId:string,jobId?:string):Promise<OfflinePreparationStatus>{
 return this.request('/api/v1/patch/online/prepare?node_id='+encodeURIComponent(nodeId)+(jobId?'&job_id='+encodeURIComponent(jobId):''));
 }
 async prepareOfflinePlan(nodeId: string, repositoryId: string, packages: {name: string; version: string}[]): Promise<OfflinePreparationStatus> {
    return this.request('/api/v1/patch/offline/prepare', {method: 'POST', body: JSON.stringify({node_id: nodeId, repository_id: repositoryId, packages})});
  }

  async getOfflinePreparation(nodeId: string, jobId?: string): Promise<OfflinePreparationStatus> {
    const params = new URLSearchParams({node_id: nodeId});
    if (jobId) params.set('job_id', jobId);
    return this.request(`/api/v1/patch/offline/prepare?${params}`);
  }

  async upsertNodePatchConfig(payload: {
    node_id: string;
    mode: "direct" | "proxy" | "airgapped";
    proxy_id?: string;
    window_id?: string;
  }): Promise<NodePatchConfig> {
    return this.request<NodePatchConfig>("/api/v1/patch/config", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  // ── Maintenance windows ────────────────────────────────────────────────
  async listMaintenanceWindows(
    tenantId: string,
  ): Promise<{ windows: MaintenanceWindow[] }> {
    return this.request<{ windows: MaintenanceWindow[] }>(
      `/api/v1/patch/maintenance-windows?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createMaintenanceWindow(payload: {
    tenant_id: string;
    name: string;
    node_ids: string[];
    opens_at: string;
    closes_at: string;
    allow_repos: string[];
  }): Promise<MaintenanceWindow> {
    return this.request<MaintenanceWindow>(
      "/api/v1/patch/maintenance-windows",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async openMaintenanceWindow(
    id: string,
  ): Promise<{ status: string; action: string }> {
    return this.request<{ status: string; action: string }>(
      `/api/v1/patch/maintenance-windows/${encodeURIComponent(id)}/open`,
      { method: "POST" },
    );
  }

  async closeMaintenanceWindow(
    id: string,
  ): Promise<{ status: string; action: string }> {
    return this.request<{ status: string; action: string }>(
      `/api/v1/patch/maintenance-windows/${encodeURIComponent(id)}/close`,
      { method: "POST" },
    );
  }

  async forceCloseMaintenanceWindow(id: string): Promise<{ status: string }> {
    return this.request<{ status: string }>(
      `/api/v1/patch/maintenance-windows/${encodeURIComponent(id)}/force-close`,
      { method: "POST" },
    );
  }

  // ── Squid proxies ──────────────────────────────────────────────────────
  async getProxyManagement(id: string): Promise<ProxyManagementView> {
    return this.request<ProxyManagementView>(`/api/v1/patch/proxies/${encodeURIComponent(id)}/management`);
  }
  async bindProxyManagement(id: string, payload: {node_id: string; client_cidrs: string[]; probe_urls: string[]}): Promise<{management: ProxyManagement}> {
    return this.request(`/api/v1/patch/proxies/${encodeURIComponent(id)}/management`, {method: 'POST', body: JSON.stringify(payload)});
  }
  async requestProxyLifecycle(id: string, action: 'install' | 'reconfigure' | 'remove', payload: {expected_revision: number; whitelist: string[]; client_cidrs: string[]; probe_urls: string[]; squid_version?: string}): Promise<{job_id: string; status: string}> {
    return this.request(`/api/v1/patch/proxies/${encodeURIComponent(id)}${action === 'remove' ? '' : `/${action}`}`, {method: action === 'remove' ? 'DELETE' : 'POST', body: JSON.stringify(payload)});
  }
  async listSquidProxies(tenantId: string): Promise<{ proxies: SquidProxy[] }> {
    return this.request<{ proxies: SquidProxy[] }>(
      `/api/v1/patch/proxies?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createSquidProxy(payload: {
    tenant_id: string;
    host: string;
    port?: number;
    whitelist: string[];
  }): Promise<SquidProxy> {
    return this.request<SquidProxy>("/api/v1/patch/proxies", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async installSquidProxy(
    id: string,
    nodeId: string,
  ): Promise<{ status: string }> {
    return this.request<{ status: string }>(
      `/api/v1/patch/proxies/${encodeURIComponent(id)}/install`,
      { method: "POST", body: JSON.stringify({ node_id: nodeId }) },
    );
  }

  async reconfigureSquidProxy(
    id: string,
    nodeId: string,
    whitelist: string[],
  ): Promise<{ status: string; validate: string }> {
    return this.request<{ status: string; validate: string }>(
      `/api/v1/patch/proxies/${encodeURIComponent(id)}/reconfigure`,
      { method: "POST", body: JSON.stringify({ node_id: nodeId, whitelist }) },
    );
  }

  async removeSquidProxy(id: string): Promise<{ status: string }> {
    return this.request<{ status: string }>(
      `/api/v1/patch/proxies/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  // ── Onboarding wizard ──────────────────────────────────────────────────
  async listOnboardingProtocols(): Promise<{
    protocols: OnboardingProtocol[];
  }> {
    return this.request<{ protocols: OnboardingProtocol[] }>(
      "/api/v1/onboarding/protocols",
    );
  }

  async testServerConnection(
    payload: TestConnectionPayload,
  ): Promise<TestConnectionResult> {
    return this.request<TestConnectionResult>(
      "/api/v1/onboarding/test-connection",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async listPortRules(
    params: {
      tenantId?: string;
      policyId?: string;
      enabled?: boolean;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<PortRule>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.policyId) search.set("policy_id", params.policyId);
    if (typeof params.enabled === "boolean")
      search.set("enabled", String(params.enabled));
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<PortRule>>(
      `/api/v1/rules/port${qs ? `?${qs}` : ""}`,
    );
  }

  async createPortRule(payload: CreatePortRulePayload): Promise<PortRule> {
    return this.request<PortRule>("/api/v1/rules/port", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async deletePortRule(id: string): Promise<void> {
    await this.request<void>(`/api/v1/rules/port/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async listLogRules(
    params: {
      tenantId?: string;
      policyId?: string;
      enabled?: boolean;
      logSource?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<LogRule>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.policyId) search.set("policy_id", params.policyId);
    if (params.logSource) search.set("log_source", params.logSource);
    if (typeof params.enabled === "boolean")
      search.set("enabled", String(params.enabled));
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<LogRule>>(
      `/api/v1/rules/log${qs ? `?${qs}` : ""}`,
    );
  }

  async createLogRule(payload: CreateLogRulePayload): Promise<LogRule> {
    return this.request<LogRule>("/api/v1/rules/log", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async deleteLogRule(id: string): Promise<void> {
    await this.request<void>(`/api/v1/rules/log/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async listAlerts(
    params: {
      tenantId?: string;
      state?: string;
      severity?: string;
      search?: string;
      since?: string;
      until?: string;
      sortBy?: string;
      sortOrder?: 'asc' | 'desc';
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<Alert>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.state) search.set("state", params.state);
    if (params.severity) search.set("severity", params.severity);
    if (params.search) search.set("q", params.search);
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (params.sortBy) search.set("sort_by", params.sortBy);
    if (params.sortOrder) search.set("sort_order", params.sortOrder);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<Alert>>(
      `/api/v1/alerts${qs ? `?${qs}` : ""}`,
    );
  }

  async generateAlertAIReview(id: string): Promise<AlertAIReview> {
    return this.request<AlertAIReview>(
      "/api/v1/alerts/" + encodeURIComponent(id) + "/forensic-review",
      { method: "POST" },
    );
  }

  async getAlert(id: string): Promise<Alert> {
    return this.request<Alert>(`/api/v1/alerts/${encodeURIComponent(id)}`);
  }

  async ackAlert(id: string): Promise<void> {
    await this.request<void>(`/api/v1/alerts/${encodeURIComponent(id)}/ack`, {
      method: "POST",
    });
  }

  async resolveAlert(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/alerts/${encodeURIComponent(id)}/resolve`,
      { method: "POST" },
    );
  }

  async updateAlertDisposition(
    id: string,
    payload: UpdateAlertDispositionPayload,
  ): Promise<Alert> {
    return this.request<Alert>(
      `/api/v1/alerts/${encodeURIComponent(id)}/disposition`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async reviewAlert(id: string, action: 'approve_close' | 'reopen', dispositionUpdatedAt?: string): Promise<Alert> {
    return this.request<Alert>(
      `/api/v1/alerts/${encodeURIComponent(id)}/review`,
      {
        method: "POST",
        body: JSON.stringify({ action, disposition_updated_at: dispositionUpdatedAt }),
      },
    );
  }

  async createAlertSOCCase(id: string): Promise<SOCCase> {
    return this.request<SOCCase>(`/api/v1/alerts/${encodeURIComponent(id)}/case`, { method: "POST" });
  }

	async attachAlertSOCCase(id: string, caseId: string): Promise<SOCCase> {
		return this.request<SOCCase>(`/api/v1/alerts/${encodeURIComponent(id)}/case`, {
			method: "POST",
			body: JSON.stringify({ case_id: caseId }),
		});
	}

  async updateAlertWorkflow(id: string, payload: { assigned_to?: string; note?: string }): Promise<Alert> {
    return this.request<Alert>(`/api/v1/alerts/${encodeURIComponent(id)}/workflow`, { method: "POST", body: JSON.stringify(payload) });
  }

  async listAccessRequests(
    params: {
      tenantId?: string;
      status?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<AccessRequest>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.status) search.set("status", params.status);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<AccessRequest>>(
      `/api/v1/access-requests${qs ? `?${qs}` : ""}`,
    );
  }

  async createAccessRequest(
    payload: CreateAccessRequestPayload,
  ): Promise<AccessRequest> {
    return this.request<AccessRequest>("/api/v1/access-requests", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async approveAccessRequest(id: string, reason = ""): Promise<AccessRequest> {
    return this.request<AccessRequest>(
      `/api/v1/access-requests/${encodeURIComponent(id)}/approve`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    );
  }

  async denyAccessRequest(id: string, reason = ""): Promise<AccessRequest> {
    return this.request<AccessRequest>(
      `/api/v1/access-requests/${encodeURIComponent(id)}/deny`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    );
  }

  async listRecommendations(
    tenantId: string,
  ): Promise<{ data: Recommendation[] }> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return this.request<{ data: Recommendation[] }>(
      `/api/v1/compliance/recommendations?${search.toString()}`,
    );
  }

  async listReports(): Promise<{ data: ReportDesc[] }> {
    return this.request<{ data: ReportDesc[] }>("/api/v1/reports");
  }

  async listSessions(
    params: {
      tenantId?: string;
      nodeId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<SessionRecording>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.nodeId) search.set("node_id", params.nodeId);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<SessionRecording>>(
      `/api/v1/sessions${qs ? `?${qs}` : ""}`,
    );
  }

  async getSessionParsed(
    id: string,
    search?: string,
  ): Promise<SessionParsedResponse> {
    const qs = new URLSearchParams();
    if (search) qs.set("search", search);
    const suffix = qs.toString();
    return this.request<SessionParsedResponse>(
      `/api/v1/sessions/${encodeURIComponent(id)}/parsed${suffix ? `?${suffix}` : ""}`,
    );
  }

  async getSessionTranscript(id: string): Promise<string> {
    const resp = await fetch(
      `${this.baseUrl}/api/v1/sessions/${encodeURIComponent(id)}/transcript`,
      {
        headers: {
          ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
        },
      },
    );
    if (!resp.ok) throw new APIError("Failed to load transcript", resp.status);
    return resp.text();
  }

  async listThreatFeeds(tenantId: string): Promise<{ data: ThreatFeed[] }> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return this.request<{ data: ThreatFeed[] }>(
      `/api/v1/threat-feeds?${search.toString()}`,
    );
  }

  async getThreatIntelSummary(params: {
    tenantId: string;
    ip?: string;
  }): Promise<ThreatIntelSummary> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.ip) search.set("ip", params.ip);
    return this.request<ThreatIntelSummary>(
      `/api/v1/threat-intel/summary?${search.toString()}`,
    );
  }

  async createThreatFeed(
    payload: CreateThreatFeedPayload,
  ): Promise<ThreatFeed> {
    return this.request<ThreatFeed>("/api/v1/threat-feeds", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updateThreatFeed(
    id: string,
    payload: UpdateThreatFeedPayload,
  ): Promise<ThreatFeed> {
    return this.request<ThreatFeed>(
      `/api/v1/threat-feeds/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  async deleteThreatFeed(id: string): Promise<void> {
    await this.request<void>(`/api/v1/threat-feeds/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async simulateRule(payload: {
    tenant_id: string;
    rule_type: string;
    window_days?: number;
    rule: Record<string, unknown>;
  }): Promise<SimulateResult> {
    return this.request<SimulateResult>("/api/v1/compliance/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  buildReportExportUrl(
    slug: string,
    params: { tenantId?: string; since?: string } = {},
  ): string {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    const qs = search.toString();
    return `${this.baseUrl}/api/v1/reports/${encodeURIComponent(slug)}${qs ? `?${qs}` : ""}`;
  }

  // streamEvents opens an authenticated Server-Sent Events stream using
  // fetch + ReadableStream. Browsers' native EventSource cannot set custom
  // Authorization headers, so we parse the SSE wire format ourselves. Returns
  // an AbortController.abort-style cleanup function.
  streamEvents(
    opts: { tenantId: string; topics?: string[]; nodeId?: string },
    onEvent: (ev: {
      topic: string;
      payload: unknown;
      tenant_id: string;
      node_id?: string;
    }) => void,
    onError?: (err: unknown) => void,
  ): () => void {
    const controller = new AbortController();
    const search = new URLSearchParams();
    search.set("tenant_id", opts.tenantId);
    if (opts.nodeId) search.set("node_id", opts.nodeId);
    if (opts.topics && opts.topics.length)
      search.set("topics", opts.topics.join(","));
    const url = `${this.baseUrl}/api/v1/events/stream?${search.toString()}`;

    const run = async () => {
      try {
        const resp = await fetch(url, {
          headers: {
            Accept: "text/event-stream",
            ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
          },
          signal: controller.signal,
        });
        if (!resp.ok || !resp.body) {
          throw new Error(`events stream status ${resp.status}`);
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = "";
        while (!controller.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let idx;
          while ((idx = buf.indexOf("\n\n")) !== -1) {
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            const dataLine = frame
              .split("\n")
              .find((l) => l.startsWith("data: "));
            if (!dataLine) continue;
            try {
              const parsed = JSON.parse(dataLine.slice(6));
              onEvent(parsed);
            } catch {
              // ignore malformed frame
            }
          }
        }
      } catch (err) {
        if (!controller.signal.aborted && onError) {
          onError(err);
        }
      }
    };
    void run();
    return () => controller.abort();
  }

  // buildBundleDownloadUrl returns the fully qualified GET URL for the air-gapped
  // bundle endpoint. The wizard points `window.location` at this URL so the
  // browser handles the tarball download directly.
  buildBundleDownloadUrl(options: BundleDownloadOptions): string {
    const search = new URLSearchParams();
    search.set("os", options.os);
    search.set("arch", options.arch);
    search.set("token", options.token);
    return `${this.baseUrl}/api/v1/agent/bundle?${search.toString()}`;
  }

  async downloadAgentBundle(options: BundleDownloadOptions): Promise<DownloadedFile> {
    const search = new URLSearchParams({ os: options.os, arch: options.arch, token: options.token });
    // A 401 can describe the enrollment credential rather than the user's
    // session. Show that error without discarding the signed-in session.
    return this.download(`/api/v1/agent/bundle?${search.toString()}`, false);
  }

  async listOfflineContentBundles(params: {
    tenantId: string;
    bundleId?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ items: OfflineContentBundle[]; pagination: PaginationMeta }> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.bundleId) search.set("bundle_id", params.bundleId);
    if (params.status) search.set("status", params.status);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    return this.request<{
      items: OfflineContentBundle[];
      pagination: PaginationMeta;
    }>(`/api/v1/offline-bundles?${search.toString()}`);
  }

  async importOfflineContentBundle(
    tenantId: string,
    bundle: Blob,
  ): Promise<OfflineContentBundle> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    return this.request<OfflineContentBundle>(
      `/api/v1/offline-bundles?${search.toString()}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: bundle,
      },
    );
  }

  async rollbackOfflineContentBundle(
    tenantId: string,
    bundleId: string,
    sequence: number,
  ): Promise<OfflineContentBundle> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    return this.request<OfflineContentBundle>(
      `/api/v1/offline-bundles/${encodeURIComponent(bundleId)}/rollback?${search.toString()}`,
      {
        method: "POST",
        body: JSON.stringify({ bundle_id: bundleId, sequence }),
      },
    );
  }

  listServerInvestigations(nodeId: string) {
    return this.request<ServerInvestigation[]>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations`);
  }

  getServerInvestigation(nodeId: string, id: string) {
    return this.request<ServerInvestigation>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations/${encodeURIComponent(id)}`);
  }

  createServerInvestigation(nodeId: string, start: string, end: string, title?: string) {
    return this.request<ServerInvestigation>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations`, {
      method: 'POST', body: JSON.stringify({ start, end, title }),
    });
  }

  updateServerInvestigation(nodeId: string, id: string, payload: InvestigationUpdate) {
    return this.request<ServerInvestigation>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations/${encodeURIComponent(id)}`, {
      method: 'POST', body: JSON.stringify(payload),
    });
  }

  listForensicArtifacts(nodeId: string, id: string) {
    return this.request<ForensicArtifact[]>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations/${encodeURIComponent(id)}/artifacts`);
  }

  preserveForensicArtifact(nodeId: string, id: string, revision: number, kind: ForensicArtifact['kind'], bytes: Blob, evidenceID?: string) {
    const query = new URLSearchParams({ revision: String(revision), kind });
    if (evidenceID) query.set('evidence_id', evidenceID);
    return this.request<ForensicArtifact>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations/${encodeURIComponent(id)}/artifacts?${query}`, {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: bytes,
    });
  }

  verifyForensicArtifact(nodeId: string, id: string, artifactID: string) {
    return this.request<ForensicArtifact>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations/${encodeURIComponent(id)}/artifacts/${encodeURIComponent(artifactID)}`);
  }

  downloadForensicArtifact(nodeId: string, id: string, artifactID: string) {
    return this.download(`/api/v1/nodes/${encodeURIComponent(nodeId)}/investigations/${encodeURIComponent(id)}/artifacts/${encodeURIComponent(artifactID)}?download=1`);
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
        ...(init.headers ?? {}),
      },
    });

    if (!response.ok) {
      if (
        response.status === HTTP_STATUS_UNAUTHORIZED &&
        this.unauthorizedHandler
      ) {
        this.unauthorizedHandler(response.headers.get("X-ControlOne-Auth-Reason"));
      }
      const message = await safeErrorMessage(response);
      throw new APIError(
        message || `Request failed with status ${response.status}`,
        response.status,
        response.headers.get("X-ControlOne-Auth-Reason") ?? undefined,
      );
    }

    if (
      response.status === 204 ||
      response.status === 205 ||
      response.headers.get("Content-Length") === "0"
    ) {
      return undefined as T;
    }

    return (await response.json()) as T;
  }

  private async download(path: string, invalidateSessionOnUnauthorized = true): Promise<DownloadedFile> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      headers: {
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      },
    });

    if (!response.ok) {
      if (
        invalidateSessionOnUnauthorized && response.status === HTTP_STATUS_UNAUTHORIZED &&
        this.unauthorizedHandler
      ) {
        this.unauthorizedHandler(response.headers.get("X-ControlOne-Auth-Reason"));
      }
      const message = await safeErrorMessage(response);
      throw new APIError(
        message || `Download failed with status ${response.status}`,
        response.status,
        response.headers.get("X-ControlOne-Auth-Reason") ?? undefined,
      );
    }

    return {
      blob: await response.blob(),
      filename: filenameFromContentDisposition(
        response.headers.get("Content-Disposition"),
      ),
      contentType: response.headers.get("Content-Type") ?? undefined,
      archiveId: response.headers.get('X-Patch-Archive-ID')??undefined,
      sha256: response.headers.get('X-Content-SHA256')??undefined,
    };
  }

  // ---- Connections / forensics (Phase 7) -------------------------------

  async listConnections(
    params: ListConnectionsParams = {},
  ): Promise<ConnectionRow[]> {
    return (await this.listConnectionsDetailed(params)).rows;
  }

  async listConnectionsDetailed(
    params: ListConnectionsParams = {},
  ): Promise<ConnectionListResult> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.ip) search.set("ip", params.ip);
    if (params.nodeId) search.set("node_id", params.nodeId);
    if (typeof params.openOnly === "boolean")
      search.set("open_only", String(params.openOnly));
    if (typeof params.externalOnly === "boolean")
      search.set("external_only", String(params.externalOnly));
    if (params.since) search.set("since", params.since);
    if (params.until) search.set("until", params.until);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    const q = search.toString();
    const resp = await this.request<
      Array<ConnectionRow | RawConnectionRow> | {
        data?: Array<ConnectionRow | RawConnectionRow>;
        source?: string;
        guardrails?: string[];
        degraded?: boolean;
      }
    >(`/api/v1/connections${q ? `?${q}` : ""}`);
    const rows = Array.isArray(resp) ? resp : resp.data ?? [];
    return {
      rows: rows.map(normalizeConnectionRow).filter((row) => Boolean(row.conn_id)),
      source: Array.isArray(resp) ? undefined : resp.source,
      guardrails: Array.isArray(resp) ? [] : resp.guardrails ?? [],
      degraded: Array.isArray(resp) ? undefined : resp.degraded || undefined,
    };
  }

  async getConnectionDetail(
    connID: string,
    params: { tenantId?: string | null } = {},
  ): Promise<ConnectionDetail> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    const q = search.toString();
    const detail = await this.request<ConnectionDetail | RawConnectionDetail>(
      `/api/v1/connections/${encodeURIComponent(connID)}${q ? `?${q}` : ""}`,
    );
    return {
      ...detail,
      connection: normalizeConnectionRow(detail.connection),
    };
  }

  async listTopTalkers(
    params: { tenantId?: string; since?: string; limit?: number } = {},
  ): Promise<TopTalker[]> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    const q = search.toString();
    const resp = await this.request<
      Array<TopTalker | RawTopTalker> | { data?: Array<TopTalker | RawTopTalker> }
    >(
      `/api/v1/connections/top-talkers${q ? `?${q}` : ""}`,
    );
    const rows = Array.isArray(resp) ? resp : resp.data ?? [];
    return rows.map(normalizeTopTalker).filter((row) => Boolean(row.ip));
  }

  async fleetHealthSnapshot(
    params: { tenantId?: string; since?: string } = {},
  ): Promise<FleetHealthSnapshot> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.since) search.set("since", params.since);
    const q = search.toString();
    return this.request<FleetHealthSnapshot>(
      `/api/v1/fleet/health${q ? `?${q}` : ""}`,
    );
  }

  async getTenantEventFilters(tenantId: string): Promise<TenantEventFilters> {
    return this.request<TenantEventFilters>(
      `/api/v1/tenants/${encodeURIComponent(tenantId)}/event-filters`,
    );
  }

  async updateTenantEventFilters(
    tenantId: string,
    payload: Partial<TenantEventFilters>,
  ): Promise<TenantEventFilters> {
    return this.request<TenantEventFilters>(
      `/api/v1/tenants/${encodeURIComponent(tenantId)}/event-filters`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    );
  }

  // ── Agent self-update ─────────────────────────────────────────────────
  async getTenantConnectorPolicy(
    tenantId: string,
  ): Promise<TenantConnectorPolicy> {
    return this.request<TenantConnectorPolicy>(
      `/api/v1/tenants/${encodeURIComponent(tenantId)}/connector-policy`,
    );
  }

  async updateTenantConnectorPolicy(
    tenantId: string,
    payload: Partial<TenantConnectorPolicy>,
  ): Promise<TenantConnectorPolicy> {
    return this.request<TenantConnectorPolicy>(
      `/api/v1/tenants/${encodeURIComponent(tenantId)}/connector-policy`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    );
  }

  async listContentPackSourceProposals(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
    q?: string;
    status?: string;
  }): Promise<ContentPackSourceProposalListResponse> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    if (params.q?.trim()) search.set("q", params.q.trim());
    if (params.status?.trim()) search.set("status", params.status.trim());
    const response =
      await this.request<RawContentPackSourceProposalListResponse>(
        `/api/v1/content-packs/source-proposals?${search.toString()}`,
      );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
      summary: response.summary,
    };
  }

  async approveContentPackSourceProposal(
    tenantId: string,
    proposalId: string,
    payload: {
      note?: string;
      collect_mode?: ContentPackSourceProposalCollectMode;
    } = {},
  ): Promise<ContentPackSourceProposal> {
    return this.request<ContentPackSourceProposal>(
      `/api/v1/content-packs/source-proposals/${encodeURIComponent(proposalId)}/approve?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async rejectContentPackSourceProposal(
    tenantId: string,
    proposalId: string,
    payload: { reason?: string; privacy_blocked?: boolean } = {},
  ): Promise<ContentPackSourceProposal> {
    return this.request<ContentPackSourceProposal>(
      `/api/v1/content-packs/source-proposals/${encodeURIComponent(proposalId)}/reject?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async getContentPackSourceHealth(
    tenantId: string,
    params: {
      limit?: number;
      offset?: number;
      q?: string;
      state?: string;
    } = {},
  ): Promise<ContentPackSourceHealthResponse> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    if (params.q?.trim()) search.set("q", params.q.trim());
    if (params.state?.trim()) search.set("state", params.state.trim());
    const response = await this.request<RawContentPackSourceHealthResponse>(
      `/api/v1/content-packs/source-health?${search.toString()}`,
    );
    return {
      ...response,
      pagination: response.pagination
        ? normalizePagination(response.pagination)
        : undefined,
    };
  }

  async createContentPackSourceHealthInvestigation(
    tenantId: string,
    payload: { runtime_state_id: string; note?: string },
  ): Promise<ContentPackSourceHealthInvestigationResponse> {
    return this.request<ContentPackSourceHealthInvestigationResponse>(
      `/api/v1/content-packs/source-health/investigate?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async createSOCCaseNote(
    tenantId: string,
    caseId: string,
    payload: { note: string; citations?: string[] },
  ): Promise<SOCCaseNote> {
    return this.request<SOCCaseNote>(
      `/api/v1/soc/cases/${encodeURIComponent(caseId)}/notes?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async listContentPackEdgeCollectors(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<ContentPackEdgeCollector>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const response = await this.request<
      RawPaginatedResponse<ContentPackEdgeCollector>
    >(`/api/v1/content-packs/collectors?${search.toString()}`);
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listContentPackOTelConfigCandidates(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<ContentPackOTelConfigCandidate>> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (typeof params.limit === "number")
      search.set("limit", params.limit.toString());
    if (typeof params.offset === "number")
      search.set("offset", params.offset.toString());
    const response = await this.request<
      RawPaginatedResponse<ContentPackOTelConfigCandidate>
    >(`/api/v1/content-packs/otel-config/candidates?${search.toString()}`);
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async getContentPackOTelConfigCandidate(
    tenantId: string,
    candidateId: string,
  ): Promise<ContentPackOTelConfigCandidateDetail> {
    return this.request<ContentPackOTelConfigCandidateDetail>(
      `/api/v1/content-packs/otel-config/candidates/${encodeURIComponent(candidateId)}?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createContentPackOTelConfigCandidate(
    tenantId: string,
    payload: ContentPackOTelConfigRenderRequest,
  ): Promise<ContentPackOTelConfigRenderResponse> {
    return this.request<ContentPackOTelConfigRenderResponse>(
      `/api/v1/content-packs/otel-config/candidates?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async approveContentPackOTelConfigCandidate(
    tenantId: string,
    candidateId: string,
    payload: { note?: string; reviewed_config_version: string },
  ): Promise<ContentPackOTelConfigCandidate> {
    return this.request<ContentPackOTelConfigCandidate>(
      `/api/v1/content-packs/otel-config/candidates/${encodeURIComponent(candidateId)}/approve?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async queueContentPackOTelConfigCandidate(
    tenantId: string,
    candidateId: string,
    payload: {
      collector_id?: string;
      note?: string;
      expected_config_version: string;
    },
  ): Promise<ContentPackOTelConfigCandidate> {
    return this.request<ContentPackOTelConfigCandidate>(
      `/api/v1/content-packs/otel-config/candidates/${encodeURIComponent(candidateId)}/queue?tenant_id=${encodeURIComponent(tenantId)}`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }

  async updateAgent(
    nodeId: string,
    targetVersion?: string,
  ): Promise<AgentUpdateResponse> {
    return this.request<AgentUpdateResponse>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/update-agent`,
      {
        method: "POST",
        body: JSON.stringify({ target_version: targetVersion ?? "" }),
      },
    );
  }

  // ── Behavioral baselines ──────────────────────────────────────────────
  async listBehavioralBaselines(
    params: {
      tenantId?: string;
      nodeId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<BehavioralBaseline>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.nodeId) search.set("node_id", params.nodeId);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<BehavioralBaseline>>(
      `/api/v1/behavioral/baselines${qs ? `?${qs}` : ""}`,
    );
  }

  async listAnomalies(
    params: {
      tenantId?: string;
      baselineId?: string;
      sourceIp?: string;
      resolved?: boolean;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<BehavioralAnomaly>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (params.baselineId) search.set("baseline_id", params.baselineId);
    if (params.sourceIp) search.set("src_ip", params.sourceIp);
    if (typeof params.resolved === "boolean")
      search.set("resolved", String(params.resolved));
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<BehavioralAnomaly>>(
      `/api/v1/behavioral/anomalies${qs ? `?${qs}` : ""}`,
    );
  }

  async suppressAnomaly(id: string): Promise<BehavioralAnomaly> {
    return this.request<BehavioralAnomaly>(
      `/api/v1/behavioral/anomalies/${encodeURIComponent(id)}/suppress`,
      {
        method: "POST",
      },
    );
  }

  async resolveAnomaly(id: string): Promise<BehavioralAnomaly> {
    return this.request<BehavioralAnomaly>(
      `/api/v1/behavioral/anomalies/${encodeURIComponent(id)}/resolve`,
      {
        method: "POST",
      },
    );
  }

  // ── Correlation rules ─────────────────────────────────────────────────
  async listCorrelationRules(
    params: {
      tenantId?: string;
      enabled?: boolean;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<PaginatedResponse<CorrelationRule>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (typeof params.enabled === "boolean")
      search.set("enabled", String(params.enabled));
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<CorrelationRule>>(
      `/api/v1/correlation-rules${qs ? `?${qs}` : ""}`,
    );
  }

  async createCorrelationRule(
    payload: CreateCorrelationRulePayload,
  ): Promise<CorrelationRule> {
    return this.request<CorrelationRule>("/api/v1/correlation-rules", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updateCorrelationRule(
    id: string,
    tenantId: string,
    payload: CreateCorrelationRulePayload,
  ): Promise<CorrelationRule> {
    return this.request<CorrelationRule>(
      `/api/v1/correlation-rules/${encodeURIComponent(id)}?tenant_id=${encodeURIComponent(tenantId)}`,
      { method: "PUT", body: JSON.stringify(payload) },
    );
  }

  // ---- DLP / Data Classification (Sprint 2) --------------------------------

  async listDLPRules(
    tenantId: string,
  ): Promise<PaginatedResponse<DataClassificationRule>> {
    return this.request<PaginatedResponse<DataClassificationRule>>(
      `/api/v1/dlp/rules?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createDLPRule(
    payload: CreateDLPRulePayload,
  ): Promise<DataClassificationRule> {
    return this.request<DataClassificationRule>("/api/v1/dlp/rules", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  // ---- Sprint 3: Compliance Evidence + Audit Reports + Frameworks ----------

  async uploadComplianceEvidence(
    formData: FormData,
  ): Promise<ComplianceEvidence> {
    const url = `${this.baseUrl}/api/v1/compliance/evidence`;
    const headers: Record<string, string> = {};
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;
    const res = await fetch(url, { method: "POST", headers, body: formData });
    if (res.status === HTTP_STATUS_UNAUTHORIZED) {
      this.unauthorizedHandler?.(res.headers.get("X-ControlOne-Auth-Reason"));
      throw new APIError("Unauthorized", res.status, res.headers.get("X-ControlOne-Auth-Reason") ?? undefined);
    }
    if (!res.ok) {
      const msg = await safeErrorMessage(res);
      throw new APIError(msg ?? res.statusText, res.status);
    }
    return res.json() as Promise<ComplianceEvidence>;
  }

  async listComplianceEvidence(params: {
    tenantId: string;
    framework?: string;
    controlRef?: string;
    evidenceType?: string;
    since?: string;
    until?: string;
    includeExpired?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<ComplianceEvidence>> {
    const q = new URLSearchParams({ tenant_id: params.tenantId });
    if (params.framework) q.set("framework", params.framework);
    if (params.controlRef) q.set("control_ref", params.controlRef);
    if (params.evidenceType) q.set("evidence_type", params.evidenceType);
    if (params.since) q.set("since", params.since);
    if (params.until) q.set("until", params.until);
    if (params.includeExpired !== undefined)
      q.set("include_expired", String(params.includeExpired));
    if (params.limit !== undefined) q.set("limit", String(params.limit));
    if (params.offset !== undefined) q.set("offset", String(params.offset));
    const raw = await this.request<{
      data: ComplianceEvidence[];
      pagination: ServerPaginationMeta;
    }>(`/api/v1/compliance/evidence?${q.toString()}`);
    return {
      data: raw.data ?? [],
      pagination: {
        total: raw.pagination?.total ?? 0,
        count: (raw.data ?? []).length,
        limit: raw.pagination?.limit ?? params.limit ?? 50,
        offset: raw.pagination?.offset ?? params.offset ?? 0,
        nextOffset: raw.pagination?.next_offset ?? null,
        prevOffset: raw.pagination?.prev_offset ?? null,
      },
    };
  }

  async deleteComplianceEvidence(id: string, tenantId: string): Promise<void> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    await this.request<void>(
      `/api/v1/compliance/evidence/${encodeURIComponent(id)}?${search.toString()}`,
      { method: "DELETE" },
    );
  }

  async listComplianceFrameworks(): Promise<{
    frameworks: string[];
    controls: Record<string, FrameworkControl[]>;
  }> {
    return this.request<{
      frameworks: string[];
      controls: Record<string, FrameworkControl[]>;
    }>("/api/v1/compliance/frameworks");
  }

  async getControlPosture(params: {
    framework: string;
    tenant_id: string;
    period_start?: string;
    period_end?: string;
  }): Promise<ControlPostureResponse> {
    const search = new URLSearchParams();
    search.set("framework", params.framework);
    search.set("tenant_id", params.tenant_id);
    if (params.period_start) search.set("period_start", params.period_start);
    if (params.period_end) search.set("period_end", params.period_end);
    return this.request<ControlPostureResponse>(
      `/api/v1/compliance/control-posture?${search.toString()}`,
    );
  }

  async createAuditReport(
    payload: CreateAuditReportPayload,
  ): Promise<AuditReport> {
    return this.request<AuditReport>("/api/v1/compliance/reports", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async deleteCorrelationRule(id: string, tenantId: string): Promise<void> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    await this.request<void>(
      `/api/v1/correlation-rules/${encodeURIComponent(id)}?${search.toString()}`,
      { method: "DELETE" },
    );
  }

  // ── Command ACLs ──────────────────────────────────────────────────────
  async listCommandACLs(
    params: { tenantId?: string; limit?: number; offset?: number } = {},
  ): Promise<PaginatedResponse<CommandACL>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    const response = await this.request<PaginatedResponse<CommandACL>>(
      `/api/v1/command-acls${qs ? `?${qs}` : ""}`,
    );
    return {
      ...response,
      data: response.data.map(normalizeCommandACL),
    };
  }

  async createCommandACL(
    payload: CreateCommandACLPayload,
  ): Promise<CommandACL> {
    const role = payload.roles?.find((item) => item.trim()) ?? "operator";
    const response = await this.request<CommandACL>("/api/v1/command-acls", {
      method: "POST",
      body: JSON.stringify({
        tenant_id: payload.tenant_id,
        name: payload.name,
        role,
        enabled: true,
        allow_commands: payload.action === "allow" ? [payload.pattern] : [],
        deny_commands: payload.action === "deny" ? [payload.pattern] : [],
        pattern: payload.pattern,
        action: payload.action,
        roles: [role],
      }),
    });
    return normalizeCommandACL(response);
  }

  async deleteCommandACL(id: string): Promise<void> {
    await this.request<void>(`/api/v1/command-acls/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  // ── Cluster rollout waves ─────────────────────────────────────────────
  async listClusters(
    params: { tenantId?: string; limit?: number; offset?: number } = {},
  ): Promise<PaginatedResponse<Cluster>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    const response = await this.request<RawPaginatedResponse<Cluster>>(
      `/api/v1/clusters${qs ? `?${qs}` : ""}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async listClusterRolloutWaves(
    params: { tenantId?: string; limit?: number; offset?: number } = {},
  ): Promise<PaginatedResponse<ClusterRolloutWave>> {
    const search = new URLSearchParams();
    if (params.tenantId) search.set("tenant_id", params.tenantId);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    const qs = search.toString();
    return this.request<PaginatedResponse<ClusterRolloutWave>>(
      `/api/v1/rollout/waves${qs ? `?${qs}` : ""}`,
    );
  }

  async updateClusterRolloutWave(
    id: string,
    payload: UpdateClusterRolloutWavePayload,
  ): Promise<ClusterRolloutWave> {
    return this.request<ClusterRolloutWave>(
      `/api/v1/rollout/waves/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  // ── MFA factors ───────────────────────────────────────────────────────
  async listMFAFactors(): Promise<{ factors: MFAFactor[] }> {
    const response = await this.request<{
      factors?: unknown[];
      data?: unknown[];
    }>("/api/v1/mfa/factors");
    const rawFactors = response.factors ?? response.data ?? [];
    return { factors: rawFactors.map(normalizeMFAFactor) };
  }

  async deleteMFAFactor(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/mfa/factors/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  async generateMFARecoveryCodes(count = 10): Promise<{
    factor_id: string;
    codes: string[];
    created_at: string;
  }> {
    return this.request<{
      factor_id: string;
      codes: string[];
      created_at: string;
    }>("/api/v1/mfa/recovery-codes", {
      method: "POST",
      body: JSON.stringify({ count }),
    });
  }

  // TOTP enrollment
  async beginTOTPEnroll(): Promise<{
    factor_id: string;
    secret: string;
    provisioning_uri: string;
  }> {
    return this.request<{
      factor_id: string;
      secret: string;
      provisioning_uri: string;
    }>("/api/v1/mfa/totp/enroll/begin", { method: "POST" });
  }

  async finishTOTPEnroll(
    factorId: string,
    code: string,
    label: string,
  ): Promise<{ factor_id: string; verified: boolean }> {
    return this.request<{ factor_id: string; verified: boolean }>(
      "/api/v1/mfa/totp/enroll/finish",
      {
        method: "POST",
        body: JSON.stringify({ factor_id: factorId, code, label }),
      },
    );
  }

  // WebAuthn enrollment
  async beginWebAuthnEnroll(): Promise<WebAuthnEnrollBeginResponse> {
    return this.request<WebAuthnEnrollBeginResponse>(
      "/api/v1/mfa/webauthn/enroll/begin",
      { method: "POST" },
    );
  }

  async finishWebAuthnEnroll(
    challengeId: string,
    label: string,
    attestation: unknown,
  ): Promise<{ factor_id: string; verified: boolean }> {
    return this.request<{ factor_id: string; verified: boolean }>(
      "/api/v1/mfa/webauthn/enroll/finish",
      {
        method: "POST",
        body: JSON.stringify({
          challenge_id: challengeId,
          label,
          attestation,
        }),
      },
    );
  }

  // ── Trust Center admin ───────────────────────────────────────────────
  async listSubprocessors(tenantId: string): Promise<unknown[]> {
    return this.request<unknown[]>(
      `/api/v1/trust/subprocessors?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createSubprocessor(
    tenantId: string,
    data: Record<string, unknown>,
  ): Promise<unknown> {
    return this.request<unknown>("/api/v1/trust/subprocessors", {
      method: "POST",
      body: JSON.stringify({ ...data, tenant_id: tenantId }),
    });
  }

  async deleteSubprocessor(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/trust/subprocessors/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  async listCertifications(tenantId: string): Promise<unknown[]> {
    return this.request<unknown[]>(
      `/api/v1/trust/certifications?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createCertification(
    tenantId: string,
    data: Record<string, unknown>,
  ): Promise<unknown> {
    return this.request<unknown>("/api/v1/trust/certifications", {
      method: "POST",
      body: JSON.stringify({ ...data, tenant_id: tenantId }),
    });
  }

  async deleteCertification(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/trust/certifications/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  async listFAQItems(tenantId: string): Promise<unknown[]> {
    return this.request<unknown[]>(
      `/api/v1/trust/faq?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createFAQItem(
    tenantId: string,
    data: Record<string, unknown>,
  ): Promise<unknown> {
    return this.request<unknown>("/api/v1/trust/faq", {
      method: "POST",
      body: JSON.stringify({ ...data, tenant_id: tenantId }),
    });
  }

  async deleteFAQItem(id: string): Promise<void> {
    await this.request<void>(`/api/v1/trust/faq/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async listIncidents(tenantId: string): Promise<unknown[]> {
    return this.request<unknown[]>(
      `/api/v1/trust/incidents?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createIncident(
    tenantId: string,
    data: Record<string, unknown>,
  ): Promise<unknown> {
    return this.request<unknown>("/api/v1/trust/incidents", {
      method: "POST",
      body: JSON.stringify({ ...data, tenant_id: tenantId }),
    });
  }

  async deleteIncident(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/trust/incidents/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  // ── Tenant remediation config ─────────────────────────────────────────
  async getTenantRemediationConfig(
    tenantId: string,
  ): Promise<TenantRemediationConfig> {
    return this.request<TenantRemediationConfig>(
      `/api/v1/tenants/${encodeURIComponent(tenantId)}/remediation-config`,
    );
  }

  async upsertTenantRemediationConfig(
    tenantId: string,
    payload: Partial<TenantRemediationConfig>,
  ): Promise<TenantRemediationConfig> {
    return this.request<TenantRemediationConfig>(
      `/api/v1/tenants/${encodeURIComponent(tenantId)}/remediation-config`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    );
  }

  // ── Worker pool status ────────────────────────────────────────────────
  async getWorkerPoolStatus(): Promise<WorkerPoolStatus> {
    return this.request<WorkerPoolStatus>("/api/v1/admin/worker-pool");
  }

  // ---- DLP / Data Classification (Sprint 2) --------------------------------

  async deleteDLPRule(id: string, tenantId: string): Promise<void> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    await this.request<void>(
      `/api/v1/dlp/rules/${encodeURIComponent(id)}?${search.toString()}`,
      { method: "DELETE" },
    );
  }

  async listColumnClassifications(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<ColumnClassification>> {
    const q = new URLSearchParams({ tenant_id: params.tenantId });
    if (params.limit !== undefined) q.set("limit", String(params.limit));
    if (params.offset !== undefined) q.set("offset", String(params.offset));
    return this.request<PaginatedResponse<ColumnClassification>>(
      `/api/v1/dlp/columns?${q}`,
    );
  }

  async listPIIFindings(params: {
    tenantId: string;
    resolved?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<PIIFinding>> {
    const q = new URLSearchParams({ tenant_id: params.tenantId });
    if (params.resolved !== undefined)
      q.set("resolved", String(params.resolved));
    if (params.limit !== undefined) q.set("limit", String(params.limit));
    if (params.offset !== undefined) q.set("offset", String(params.offset));
    return this.request<PaginatedResponse<PIIFinding>>(
      `/api/v1/dlp/findings?${q}`,
    );
  }

  async resolvePIIFinding(id: string, tenantId: string): Promise<void> {
    const search = new URLSearchParams({ tenant_id: tenantId });
    await this.request<void>(
      `/api/v1/dlp/findings/${encodeURIComponent(id)}/resolve?${search.toString()}`,
      { method: "POST" },
    );
  }

  async seedDLPRules(tenantId: string): Promise<{ seeded: number }> {
    return this.request<{ seeded: number }>("/api/v1/dlp/seed-rules", {
      method: "POST",
      body: JSON.stringify({ tenant_id: tenantId }),
    });
  }

  // ---- Sprint 3: Audit Reports --------------------------------

  async listAuditReports(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<AuditReport>> {
    const q = new URLSearchParams({ tenant_id: params.tenantId });
    if (params.limit !== undefined) q.set("limit", String(params.limit));
    if (params.offset !== undefined) q.set("offset", String(params.offset));
    const raw = await this.request<{
      data: AuditReport[];
      pagination: ServerPaginationMeta;
    }>(`/api/v1/compliance/reports?${q.toString()}`);
    return {
      data: raw.data ?? [],
      pagination: {
        total: raw.pagination?.total ?? 0,
        count: (raw.data ?? []).length,
        limit: raw.pagination?.limit ?? params.limit ?? 50,
        offset: raw.pagination?.offset ?? params.offset ?? 0,
        nextOffset: raw.pagination?.next_offset ?? null,
        prevOffset: raw.pagination?.prev_offset ?? null,
      },
    };
  }

  buildReportDownloadUrl(id: string, tenantId: string): string {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return `${this.baseUrl}/api/v1/compliance/reports/${encodeURIComponent(id)}/download?${search.toString()}`;
  }

  async downloadAuditReport(
    id: string,
    tenantId: string,
  ): Promise<DownloadedFile> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return this.download(
      `/api/v1/compliance/reports/${encodeURIComponent(id)}/download?${search.toString()}`,
    );
  }

  buildEvidenceDownloadUrl(id: string, tenantId: string): string {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return `${this.baseUrl}/api/v1/compliance/evidence/${encodeURIComponent(id)}/download?${search.toString()}`;
  }

  async downloadComplianceEvidence(
    id: string,
    tenantId: string,
  ): Promise<DownloadedFile> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    return this.download(
      `/api/v1/compliance/evidence/${encodeURIComponent(id)}/download?${search.toString()}`,
    );
  }

  // ---- Compliance Reviews ----------------------------------------

  async listComplianceReviews(params: {
    tenantId: string;
    limit?: number;
    offset?: number;
  }): Promise<PaginatedResponse<ComplianceReview>> {
    const q = new URLSearchParams({ tenant_id: params.tenantId });
    if (params.limit !== undefined) q.set("limit", String(params.limit));
    if (params.offset !== undefined) q.set("offset", String(params.offset));
    const raw = await this.request<{
      data: ComplianceReview[];
      pagination: ServerPaginationMeta;
    }>(`/api/v1/compliance/reviews?${q.toString()}`);
    return {
      data: raw.data ?? [],
      pagination: {
        total: raw.pagination?.total ?? 0,
        count: (raw.data ?? []).length,
        limit: raw.pagination?.limit ?? params.limit ?? 50,
        offset: raw.pagination?.offset ?? params.offset ?? 0,
        nextOffset: raw.pagination?.next_offset ?? null,
        prevOffset: raw.pagination?.prev_offset ?? null,
      },
    };
  }

  async createComplianceReview(
    payload: CreateComplianceReviewPayload,
  ): Promise<ComplianceReview> {
    return this.request<ComplianceReview>("/api/v1/compliance/reviews", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async completeComplianceReview(
    id: string,
    notes?: string,
  ): Promise<ComplianceReview> {
    return this.request<ComplianceReview>(
      `/api/v1/compliance/reviews/${encodeURIComponent(id)}/complete`,
      {
        method: "POST",
        body: JSON.stringify({ notes }),
      },
    );
  }

  async deleteComplianceReview(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/compliance/reviews/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  // ---- Misconduct & whistleblowing (UC7) -----------------------------
  // Investigator-gated case CRUD. The public submit + status endpoints are
  // exported as standalone functions below (they bypass the bearer-token
  // header so they work on the unauthenticated /intake routes).

  async listMisconductCases(params: {
    tenantId: string;
    status?: "open" | "investigating" | "closed";
    limit?: number;
    offset?: number;
  }): Promise<{
    data: MisconductCase[];
    pagination: { total: number; limit: number; offset: number };
  }> {
    const search = new URLSearchParams();
    search.set("tenant_id", params.tenantId);
    if (params.status) search.set("status", params.status);
    if (typeof params.limit === "number")
      search.set("limit", String(params.limit));
    if (typeof params.offset === "number")
      search.set("offset", String(params.offset));
    return this.request(`/api/v1/misconduct/cases?${search.toString()}`);
  }

  async createMisconductCase(
    payload: CreateMisconductCasePayload,
  ): Promise<MisconductCase> {
    return this.request<MisconductCase>("/api/v1/misconduct/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async getMisconductCase(id: string): Promise<MisconductCase> {
    return this.request<MisconductCase>(
      `/api/v1/misconduct/cases/${encodeURIComponent(id)}`,
    );
  }

  async updateMisconductCase(
    id: string,
    payload: UpdateMisconductCasePayload,
  ): Promise<MisconductCase> {
    return this.request<MisconductCase>(
      `/api/v1/misconduct/cases/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  async listCaseSignals(id: string): Promise<{ data: RiskSignal[] }> {
    return this.request(
      `/api/v1/misconduct/cases/${encodeURIComponent(id)}/signals`,
    );
  }

  async listCaseEvidence(id: string): Promise<{ data: CaseEvidenceLink[] }> {
    return this.request(
      `/api/v1/misconduct/cases/${encodeURIComponent(id)}/evidence`,
    );
  }

  async attachCaseEvidence(
    id: string,
    evidenceId: string,
  ): Promise<CaseEvidenceLink> {
    return this.request<CaseEvidenceLink>(
      `/api/v1/misconduct/cases/${encodeURIComponent(id)}/evidence`,
      {
        method: "POST",
        body: JSON.stringify({ evidence_id: evidenceId }),
      },
    );
  }

  // ── Finacle integration (UC6) ────────────────────────────────────────────
  async listFinacleConnections(
    tenantId: string,
  ): Promise<{ connections: FinacleConnection[] }> {
    return this.request<{ connections: FinacleConnection[] }>(
      `/api/v1/finacle/connections?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createFinacleConnection(
    payload: CreateFinacleConnectionPayload,
  ): Promise<FinacleConnection> {
    return this.request<FinacleConnection>("/api/v1/finacle/connections", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updateFinacleConnection(
    id: string,
    payload: UpdateFinacleConnectionPayload,
  ): Promise<FinacleConnection> {
    return this.request<FinacleConnection>(
      `/api/v1/finacle/connections/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  async deleteFinacleConnection(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/finacle/connections/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  async testFinacleConnection(
    id: string,
  ): Promise<FinacleConnectionTestResult> {
    return this.request<FinacleConnectionTestResult>(
      `/api/v1/finacle/connections/${encodeURIComponent(id)}/test`,
      { method: "POST" },
    );
  }

  async listFinacleShiftConfigs(
    tenantId: string,
  ): Promise<{ configs: FinacleShiftConfig[] }> {
    return this.request<{ configs: FinacleShiftConfig[] }>(
      `/api/v1/finacle/shift-configs?tenant_id=${encodeURIComponent(tenantId)}`,
    );
  }

  async createFinacleShiftConfig(
    payload: CreateFinacleShiftConfigPayload,
  ): Promise<FinacleShiftConfig> {
    return this.request<FinacleShiftConfig>("/api/v1/finacle/shift-configs", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updateFinacleShiftConfig(
    id: string,
    payload: UpdateFinacleShiftConfigPayload,
  ): Promise<FinacleShiftConfig> {
    return this.request<FinacleShiftConfig>(
      `/api/v1/finacle/shift-configs/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  async deleteFinacleShiftConfig(id: string): Promise<void> {
    await this.request<void>(
      `/api/v1/finacle/shift-configs/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
  }

  async listFinacleProfiles(
    tenantId: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<PaginatedResponse<FinacleProfile>> {
    const search = new URLSearchParams();
    search.set("tenant_id", tenantId);
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined)
      search.set("offset", String(params.offset));
    const response = await this.request<RawPaginatedResponse<FinacleProfile>>(
      `/api/v1/finacle/profiles?${search.toString()}`,
    );
    return {
      data: response.data,
      pagination: normalizePagination(response.pagination),
    };
  }

  async updateFinacleProfile(
    id: string,
    payload: UpdateFinacleProfilePayload,
  ): Promise<FinacleProfile> {
    return this.request<FinacleProfile>(
      `/api/v1/finacle/profiles/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    );
  }

  async triggerFinacleShiftRotate(
    payload: FinacleShiftRotatePayload,
  ): Promise<FinacleShiftRotateResponse> {
    return this.request<FinacleShiftRotateResponse>(
      "/api/v1/finacle/shift-rotate",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    );
  }
}

// ---- Public misconduct intake helpers (no auth) ----------------------
//
// These mirror the trust-center pattern (see TrustCenter.tsx — uses raw
// fetch instead of the APIClient because the bearer token would be
// undefined on the /intake routes anyway and we don't want to leak any
// session token to a public surface).

export interface MisconductChallenge {
  challenge: string;
  difficulty: number;
}

export interface MisconductSubmitResponse {
  token: string;
  message: string;
}

export interface MisconductStatusResponse {
  status: "received" | "under_review" | "closed" | "unknown";
}

export async function fetchMisconductChallenge(): Promise<MisconductChallenge> {
  const r = await fetch("/api/v1/misconduct/challenge");
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

export async function submitWhistleblowerReport(payload: {
  description: string;
  approximate_date: string;
  subject_role: string;
  challenge: string;
  nonce: string;
}): Promise<MisconductSubmitResponse> {
  const r = await fetch("/api/v1/misconduct/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    const text = await r.text();
    throw new APIError(text || `HTTP ${r.status}`, r.status);
  }
  return r.json();
}

export async function fetchIntakeStatus(
  token: string,
): Promise<MisconductStatusResponse> {
  const r = await fetch("/api/v1/misconduct/intake-status", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  if (!r.ok) throw new APIError(`HTTP ${r.status}`, r.status);
  return r.json();
}

// ---- Misconduct types (UC7) -----------------------------------------

export interface MisconductCase {
  id: string;
  tenant_id: string;
  status: "open" | "investigating" | "closed";
  opened_at: string;
  opened_by?: string;
  summary: string;
  risk_score: number;
  subject_user_id?: string;
  subject_label?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateMisconductCasePayload {
  tenant_id: string;
  summary: string;
  subject_user_id?: string;
  subject_label?: string;
}

export interface UpdateMisconductCasePayload {
  status?: "open" | "investigating" | "closed";
  summary?: string;
  subject_user_id?: string;
  subject_label?: string;
}

export interface RiskSignal {
  id: string;
  case_id: string;
  signal_type: string;
  severity: "critical" | "high" | "medium" | "low";
  source_id?: string;
  source_table?: string;
  occurred_at: string;
  weight: number;
}

export interface CaseEvidenceLink {
  case_id: string;
  evidence_id: string;
  attached_at: string;
}

// ---- Connection / forensic types -------------------------------------

export interface ListConnectionsParams {
  tenantId?: string;
  ip?: string;
  nodeId?: string;
  openOnly?: boolean;
  externalOnly?: boolean;
  since?: string;
  until?: string;
  limit?: number;
}

// ── Network Security (PR 3) ────────────────────────────────────────────────

export interface EntityActionResponse {
  id: string;
  tenant_id: string;
  entity_type: string;
  entity_id: string;
  action: string;
  reason?: string;
  ttl_seconds?: number;
  expires_at?: string;
  created_by?: string;
  created_at: string;
  nodes_dispatched: number;
  node_ids?: string[];
  scope?: "affected" | "fleet";
}

export interface ActiveBlock {
  EntityActionID: string;
  TenantID: string;
  EntityType: string;
  EntityID: string;
  Action: string;
  Reason?: string;
  ExpiresAt?: string;
  CreatedAt: string;
  Provenance: "auto" | "manual";
  TotalNodes: number;
  NodesApplied: number;
  NodesFailed: number;
  NodesPending: number;
  NodesRemoving: number;
  NodesRemoved: number;
}

export interface IPBlockStatus {
  active: boolean;
  state: "unblocked" | "blocking" | "blocked" | "unblocking" | "partial" | "failed";
  scope: "affected" | "fleet";
  fleet_nodes: number;
  fleet_target_nodes: number;
  target_nodes: number;
  provenance: "auto" | "manual";
  nodes_applied: number;
  nodes_pending: number;
  nodes_removing: number;
  nodes_failed: number;
  expires_at?: string;
}

export interface IPBlockProposal {
  id: string;
  tenant_id: string;
  finding_id?: string;
  entity_action_id?: string;
  ip_cidr: string;
  scope: string;
  target_type: string;
  target_id?: string;
  server_group: string;
  app: string;
  vhost: string;
  enforcement: string;
  status:
    | "proposed"
    | "approved"
    | "canary"
    | "dispatching"
    | "active"
    | "failed"
    | "expired"
    | "removed"
    | "denied"
    | "rejected"
    | "rolled_back";
  reason: string;
  score: number;
  expires_at?: string;
  approved_by?: string;
  approved_at?: string;
  last_error?: string;
  protected_override: boolean;
  protected_override_reason?: string;
  created_at: string;
  updated_at: string;
}

export interface ASNBlockProposalSkipped {
  source_ip: string;
  reason: string;
}

export interface ASNBlockProposalsResponse {
  asn: string;
  total_candidates: number;
  created: IPBlockProposal[];
  skipped: ASNBlockProposalSkipped[];
  limit: number;
  generated_at: string;
}

export interface IPBehaviorCountrySummary {
  country_code: string;
  country: string;
  unique_source_ips: number;
  request_count: number;
  bytes_out: number;
  status_counts: Record<string, number>;
  first_seen_at: string;
  last_seen_at: string;
  top_asns?: string[];
  top_apps?: string[];
  server_groups?: string[];
}

export interface IPBehaviorOverview {
  tenant_id: string;
  since: string;
  request_count: number;
  bytes_out: number;
  status_counts: Record<string, number>;
  top_countries: IPBehaviorCountrySummary[];
  generated_at: string;
}

export interface IPBehaviorIPProfile {
  source_ip: string;
  countries: string[];
  asns: string[];
  isps?: string[];
  apps?: string[];
  server_groups?: string[];
  node_ids?: string[];
  history?: IPBehaviorHistoryPoint[];
  request_count: number;
  bytes_out: number;
  status_counts: Record<string, number>;
  first_seen_at: string;
  last_seen_at: string;
}

export interface IPBehaviorHistoryPoint {
  hour_ts: string;
  request_count: number;
  bytes_out: number;
  status_counts: Record<string, number>;
}

export interface IPBehaviorBaseline {
  id?: string;
  tenant_id?: string;
  dimension?: string;
  dimension_key?: string;
  baseline?: Record<string, unknown>;
  window_days?: number;
  sample_count?: number;
  computed_at?: string;
  ID?: string;
  TenantID?: string;
  Dimension?: string;
  DimensionKey?: string;
  Baseline?: Record<string, unknown>;
  WindowDays?: number;
  SampleCount?: number;
  ComputedAt?: string;
}

export interface WebserverInstance {
  ID: string;
  TenantID: string;
  NodeID: string;
  Kind: string;
  Version: string;
  ServiceName: string;
  ConfigPath: string;
  AccessLogPath: string;
  ErrorLogPath: string;
  VHosts?: Record<string, unknown>[];
  Capabilities?: Record<string, unknown>;
  ObservedAt: string;
}

export interface WebserverConfigActionResponse {
  job_id: string;
  action_id: string;
  status: string;
  created_at?: string;
}

export interface WebserverConfigActionHistory {
  id: string;
  tenant_id: string;
  node_id: string;
  webserver_instance_id?: string;
  job_id?: string;
  action: string;
  status: string;
  policy?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error_message?: string;
  created_at: string;
  updated_at: string;
}

export interface WebserverConfigReceipt {
  id: string;
  tenant_id: string;
  node_id: string;
  webserver_instance_id?: string;
  action_id?: string;
  action: string;
  checksum_before?: string;
  checksum_after?: string;
  validation_status: string;
  reload_status: string;
  rollback_ref?: string;
  diff?: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface WebserverConfigActionPayload {
  tenant_id: string;
  node_id: string;
  policy?: Record<string, unknown>;
}

export interface OfflineContentBundle {
  id?: string;
  tenant_id?: string;
  bundle_id: string;
  version: string;
  sequence: number;
  status: string;
  public_key_fingerprint: string;
  manifest_sha256: string;
  storage_path: string;
  contents: Array<Record<string, unknown>>;
  warnings: string[];
  error?: string;
  imported_at: string;
  issued_at?: string;
  expires_at?: string;
}

export interface NodeFirewallRule {
  ID: string;
  EntityActionID: string;
  NodeID: string;
  TenantID: string;
  Action: string;
  Direction: string;
  Protocol?: string;
  Port?: number;
  Source?: string;
  Dest?: string;
  Tag: string;
  Status: "pending" | "applied" | "failed" | "removed";
  Error?: string;
  JobID?: string;
  RequestedAt: string;
  AppliedAt?: string;
  RemovedAt?: string;
}

// ── Patch Management (PR 4) ────────────────────────────────────────────────

export interface PatchDeploymentSummary {
  total: number;
  pending: number;
  in_progress: number;
  completed: number;
  partial: number;
  failed: number;
  pending_approvals: number;
  expired_approvals: number;
  active_nodes: number;
  inventory_nodes: number;
  fresh_inventory_nodes: number;
  direct_nodes: number;
  proxy_nodes: number;
  airgapped_nodes: number;
  known_affected_nodes: number;
  known_active_findings: number;
  known_critical_findings: number;
  known_high_findings: number;
  known_kev_findings: number;
  known_patchable_findings: number;
  assessment?: {
    status: 'partial' | 'expired' | 'unavailable';
    feed_count: number;
    coverage: string;
  };
  windows_scheduled: number;
  windows_open: number;
  windows_closing: number;
  proxies_healthy: number;
  proxies_degraded: number;
  generated_at: string;
}

export interface PatchDeployment {
  ID: string;
  TenantID: string;
  Mode: "direct" | "proxy" | "airgapped";
  Status: "pending" | "in_progress" | "completed" | "partial" | "failed";
  TargetNodeCount: number;
  RequestedBy?: string;
  RequestedAt: string;
  StartedAt?: string;
  FinishedAt?: string;
  Summary?: Record<string, unknown>;
  nodes_pending?: number;
  nodes_applied?: number;
  nodes_failed?: number;
}

export interface NodePatchState {
	Verification?: PatchVerification;
  ID: string;
  DeploymentID: string;
  NodeID: string;
  TenantID: string;
  Status: "pending" | "applied" | "failed";
  PackagesUpgraded?: number;
  LogTail?: string;
  Error?: string;
  JobID?: string;
  RequestedAt: string;
  AppliedAt?: string;
}

// PatchDeployResponse mirrors patchDeployResponse on the server. The
// awaiting_approval list (PR #65) carries one entry per node parked behind
// the approval gate when the tenant has patch_requires_approval=true.
export interface PatchDeployResponse {
  deployment: PatchDeployment;
  node_count: number;
  succeeded?: string[];
  failed?: { node_id: string; error: string }[];
  gate_blocked?: { node_id: string; reason: string }[];
  awaiting_approval?: {
    node_id: string;
    approval_id?: string;
    reason?: string;
  }[];
}

// PatchApproval mirrors patchApprovalResponse on the server.
export interface PatchApproval {
 online_plan?:ExactOnlinePlan;
	 published_offline_plan_sha256?: string;
	 offline_content?: OfflinePatchContent;
  package_scope_available?: boolean;
  package_allowlist?: string[];
  package_denylist?: string[];
  id: string;
  tenant_id: string;
  deployment_id: string;
  node_id: string;
  mode: string;
  proxy_id?: string;
  window_id?: string;
  status: "pending" | "approved" | "denied" | "expired";
  approved_by?: string;
  approved_at?: string;
  created_at: string;
  expires_at: string;
  job_id?: string;
}

export interface ExactOnlinePlan {
 version:1; sha256:string; node_id:string; mode:'direct'|'proxy'; repository_hosts?:string[]; proxy_url?:string; transport_context:string;
 installed_state_sha256:string; inputs_sha256:string; manifest_sha256:string; artifacts_sha256?:string; requested:string[];
 resolved:{name:string;version:string}[];
 review:{prepared_at:string;expires_at:string;changes:{name:string;installed_version:string;proposed_version:string;role:'requested'|'dependency'}[];reboot:'unknown';service_impact:'requires_operator_review'};
}

export interface OfflinePatchContent {
  format: 2 | 3;
  review?: {
    prepared_at: string; expires_at: string;
    changes: {name:string; installed_version:string; proposed_version:string; role:'requested'|'dependency'}[];
    reboot: 'unknown'; service_impact: 'requires_operator_review';
  };
  manifest_sha256: string;
  installed_status_sha256: string;
  keyring_sha256: string;
  suite: string;
  component: string;
  architecture: string;
  requested: { name: string; version: string }[];
  resolved: { name: string; version: string }[];
}

// ── Patch Management — Wave C (proxy / airgapped / Squid / windows) ──────

export interface NodePatchConfig {
  NodeID: string;
  Mode: "direct" | "proxy" | "airgapped";
  ProxyID?: string;
  WindowID?: string;
  UpdatedAt: string;
}

export interface MaintenanceWindow {
  ID: string;
  TenantID: string;
  Name: string;
  NodeIDs: string[];
  OpensAt: string;
  ClosesAt: string;
  AllowRepos: string[];
  Status: "scheduled" | "open" | "closing" | "closed" | "aborted";
  OpenedBy?: string;
  ForceClosedAt?: string;
  CreatedAt: string;
  UpdatedAt: string;
}

export interface ProxyManagement {
  proxy_id: string;
  node_id: string;
  revision: number;
  client_cidrs: string[];
  probe_urls: string[];
  last_job_id?: string;
}
export interface ProxyManagementView {
  message?: string;
  management: ProxyManagement | null;
  job: Job | null;
  eligible: boolean;
  reason: string;
}
export interface SquidProxy {
  Evidence?: {state: string; message: string; job_id?: string};
  ID: string;
  TenantID: string;
  Host: string;
  Port: number;
  Status: "registered" | "installing" | "healthy" | "degraded" | "removing" | "removed";
  Whitelist: string[];
  LastValidatedAt?: string;
  LastError?: string;
  CreatedAt: string;
  UpdatedAt: string;
}

export interface ConnectionRow {
  conn_id: string;
  node_id?: string;
  correlation_id?: string;
  bastion_session_id?: string;
  started_at: string;
  ended_at?: string;
  duration_ms?: number;
  direction?: string;
  pid?: number;
  process_name?: string;
  cmdline?: string;
  user_name?: string;
  src_ip?: string;
  src_port?: number;
  dst_ip?: string;
  dst_port?: number;
  protocol?: string;
  bytes_in?: number;
  bytes_out?: number;
  packets_in?: number;
  packets_out?: number;
  threat_match?: boolean;
  threat_feed?: string;
  threat_score?: number;
  closed_reason?: string;
}

type RawConnectionRow = Partial<ConnectionRow> & Record<string, unknown>;

export interface ConnectionListResult {
  rows: ConnectionRow[];
  source?: string;
  guardrails: string[];
  degraded?: boolean;
}

interface RawConnectionDetail {
  connection: ConnectionRow | RawConnectionRow;
  events: ForensicEvent[];
}

function rawString(row: RawConnectionRow, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const value = row[key];
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (trimmed && trimmed !== '0001-01-01T00:00:00Z') return trimmed;
    }
  }
  return undefined;
}

function rawNumber(row: RawConnectionRow, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const value = row[key];
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'string' && value.trim() !== '') {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return undefined;
}

function rawBoolean(row: RawConnectionRow, ...keys: string[]): boolean | undefined {
  for (const key of keys) {
    const value = row[key];
    if (typeof value === 'boolean') return value;
    if (typeof value === 'string') {
      if (value.toLowerCase() === 'true') return true;
      if (value.toLowerCase() === 'false') return false;
    }
  }
  return undefined;
}

function normalizeConnectionRow(raw: ConnectionRow | RawConnectionRow): ConnectionRow {
  const row = raw as RawConnectionRow;
  return {
    conn_id: rawString(row, 'conn_id', 'ConnID') ?? '',
    node_id: rawString(row, 'node_id', 'NodeID'),
    correlation_id: rawString(row, 'correlation_id', 'CorrelationID'),
    bastion_session_id: rawString(row, 'bastion_session_id', 'BastionSession'),
    started_at: rawString(row, 'started_at', 'StartedAt') ?? '',
    ended_at: rawString(row, 'ended_at', 'EndedAt'),
    duration_ms: rawNumber(row, 'duration_ms', 'DurationMS'),
    direction: rawString(row, 'direction', 'Direction'),
    pid: rawNumber(row, 'pid', 'PID'),
    process_name: rawString(row, 'process_name', 'ProcessName'),
    cmdline: rawString(row, 'cmdline', 'Cmdline'),
    user_name: rawString(row, 'user_name', 'UserName'),
    src_ip: rawString(row, 'src_ip', 'SrcIP'),
    src_port: rawNumber(row, 'src_port', 'SrcPort'),
    dst_ip: rawString(row, 'dst_ip', 'DstIP'),
    dst_port: rawNumber(row, 'dst_port', 'DstPort'),
    protocol: rawString(row, 'protocol', 'Protocol'),
    bytes_in: rawNumber(row, 'bytes_in', 'BytesIn'),
    bytes_out: rawNumber(row, 'bytes_out', 'BytesOut'),
    packets_in: rawNumber(row, 'packets_in', 'PacketsIn'),
    packets_out: rawNumber(row, 'packets_out', 'PacketsOut'),
    threat_match: rawBoolean(row, 'threat_match', 'ThreatMatch'),
    threat_feed: rawString(row, 'threat_feed', 'ThreatFeed'),
    threat_score: rawNumber(row, 'threat_score', 'ThreatScore'),
    closed_reason: rawString(row, 'closed_reason', 'ClosedReason'),
  };
}

function normalizeTopTalker(raw: TopTalker | RawTopTalker): TopTalker {
  const row = raw as RawTopTalker;
  const threatHits = rawNumber(row, 'threat_hits', 'ThreatHits');
  const normalized: TopTalker = {
    ip: rawString(row, 'ip', 'IP') ?? '',
    bytes_out: rawNumber(row, 'bytes_out', 'BytesOut') ?? 0,
    bytes_in: rawNumber(row, 'bytes_in', 'BytesIn') ?? 0,
    conn_count: rawNumber(row, 'conn_count', 'connections', 'Connections') ?? 0,
    threat_match: rawBoolean(row, 'threat_match', 'ThreatMatch') ?? ((threatHits ?? 0) > 0),
  };
  if (threatHits !== undefined) normalized.threat_hits = threatHits;
  return normalized;
}

export interface ForensicEvent {
  ts: string;
  source: "event" | "file" | "db" | "log" | "alert" | "process";
  event_type: string;
  pid?: number;
  process_name?: string;
  user_name?: string;
  path?: string;
  op?: string;
  bytes?: number;
  query_text?: string;
  rows_affected?: number;
  exec_time_ms?: number;
  message?: string;
  severity?: string;
}

export interface ConnectionDetail {
  connection: ConnectionRow;
  events: ForensicEvent[];
}

export interface TopTalker {
  ip: string;
  bytes_out: number;
  bytes_in: number;
  conn_count: number;
  threat_match: boolean;
  threat_hits?: number;
}

type RawTopTalker = Partial<TopTalker> & Record<string, unknown>;

export interface NodeHealthSummary {
  node_id: string;
  hostname?: string;
  cluster_id?: string;
  cpu_p95?: number;
  mem_p95?: number;
  conn_count?: number;
  threat_hits?: number;
  alerts_open?: number;
  state?: "healthy" | "warning" | "degraded" | "critical" | "unknown";
}

export interface FleetHealthSnapshot {
  source: "doris" | "postgres-fallback";
  totals: {
    nodes: number;
    healthy: number;
    warning: number;
    degraded: number;
    critical: number;
    unknown: number;
  };
  nodes: NodeHealthSummary[];
}

export interface TenantEventFilters {
  tenant_id: string;
  capture_external: boolean;
  capture_internal_summary: boolean;
  capture_listening_changes: boolean;
  capture_files: boolean;
  capture_db_queries: boolean;
  threat_match_full: boolean;
  file_paths_watch: string[];
  file_size_min_bytes: number;
  allowlist_cidrs: string[];
  denylist_cidrs: string[];
  trusted_proxy_cidrs: string[];
  db_query_text_capture: boolean;
  forensic_mode: boolean;
  connector_auto_connect_medium_risk?: boolean;
  connector_auto_connect_high_risk?: boolean;
  connector_auto_connect_programs?: string[];
  connector_approval_required_programs?: string[];
  connector_blocked_programs?: string[];
}

export interface TenantConnectorPolicy {
  tenant_id: string;
  allow_medium_risk: boolean;
  allow_high_risk: boolean;
  auto_connect_programs: string[];
  approval_required_programs: string[];
  blocked_programs: string[];
  updated_at?: string;
}

export interface ContentPackSourceProposal {
  id: string;
  tenant_id: string;
  node_id: string;
  proposal_id: string;
  kind: string;
  program: string;
  source_id?: string;
  collector_type?: string;
  formatter?: string;
  status: string;
  confidence: number;
  risk?: string;
  auto_connect_eligible: boolean;
  requires_approval: boolean;
  reason?: string;
  paths?: string[];
  evidence?: string[];
  labels?: Record<string, string>;
  first_seen_at: string;
  last_seen_at: string;
  approved_by_subject?: string;
  approved_at?: string;
  approval_note?: string;
  collect_mode?: ContentPackSourceProposalCollectMode | string;
  rejected_by_subject?: string;
  rejected_at?: string;
  rejection_reason?: string;
  created_at: string;
  updated_at: string;
}

export interface ContentPackSourceProposalSummary {
  total: number;
  by_status: Record<string, number>;
}

export type ContentPackSourceProposalCollectMode =
  | "observe_only"
  | "metadata_only"
  | "collect_parsed"
  | "collect_raw"
  | "disabled";

export interface ContentPackSourceRuntimeMetrics {
  events_received?: number;
  events_parsed?: number;
  events_failed?: number;
  events_dropped?: number;
  queue_depth?: number;
  retry_count?: number;
  [key: string]: number | undefined;
}

export interface ContentPackSourceHealthAction {
  id: string;
  action: string;
  label: string;
  description?: string;
  enabled: boolean;
}

export interface ContentPackSourceHealth {
  runtime_state_id?: string;
  source_instance_id?: string;
  collector_id: string;
  source_id: string;
  receiver_id?: string;
  node_id?: string;
  pack_id?: string;
  pack_version?: string;
  parser_id?: string;
  collector_mode?: string;
  config_version?: string;
  content_version?: string;
  display_name?: string;
  coverage_state: string;
  approval_required?: boolean;
  approval_id?: string;
  metrics?: ContentPackSourceRuntimeMetrics;
  labels?: Record<string, string>;
  last_event_at?: string;
  last_parsed_at?: string;
  last_health_at?: string;
  last_error?: string;
  recommended_actions?: ContentPackSourceHealthAction[];
}

export type ContentPackSourceHealthInvestigationCase = SOCCase;

export interface ContentPackSourceHealthInvestigationResponse {
  case_id: string;
  case: ContentPackSourceHealthInvestigationCase;
}

export interface ContentPackSourceHealthResponse {
  tenant_id: string;
  generated_at: string;
  items: ContentPackSourceHealth[];
  totals: {
    sources: number;
    collectors_reporting: number;
    by_state: Record<string, number>;
    metrics?: ContentPackSourceRuntimeMetrics;
  };
  pagination?: PaginationMeta;
}

type RawContentPackSourceHealthResponse = Omit<
  ContentPackSourceHealthResponse,
  "pagination"
> & {
  pagination?: ServerPaginationMeta;
};

export interface ContentPackOTelCollectorSourcePlan {
  source_id: string;
  pack_id?: string;
  pack_version?: string;
  mode: string;
  receiver: string;
  receiver_ids: string[];
  pipeline_id: string;
  pipeline_type: string;
  resource_processor_id: string;
  collect_mode?: string;
  approval_ref?: string;
  warnings?: string[];
}

export interface ContentPackOTelConfigRenderRequest {
  endpoint: string;
  collector_id?: string;
  source_ids?: string[];
  source_proposal_ids?: string[];
  sources?: Array<{
    source_id: string;
    mode?: string;
    collect_mode?: string;
    approval_ref?: string;
  }>;
  headers?: Record<string, string>;
  insecure_tls?: boolean;
  compression?: string;
  timeout?: string;
  memory_limit_mib?: number;
  memory_spike_limit_mib?: number;
  batch_timeout?: string;
  batch_send_batch_size?: number;
  network_logs_endpoint?: string;
  disable_persistent_storage?: boolean;
  storage_extension_id?: string;
  storage_directory?: string;
  exporter_queue_size?: number;
  exporter_queue_consumers?: number;
  exporter_retry_max_elapsed_time?: string;
  source_approval_refs?: Record<string, string>;
  additional_attributes?: Record<string, string>;
}

export interface ContentPackOTelConfigRenderResponse {
  tenant_id: string;
  generated_at: string;
  snapshot_id: string;
  snapshot_created_at: string;
  config_version: string;
  candidate_id?: string;
  candidate_status?: string;
  sources: ContentPackOTelCollectorSourcePlan[];
  warnings?: string[];
  config: Record<string, unknown>;
  yaml: string;
}

export interface ContentPackOTelConfigCandidate {
  id: string;
  tenant_id: string;
  registry_snapshot_id?: string;
  status: string;
  config_version: string;
  collector_id?: string;
  endpoint?: string;
  source_ids?: string[];
  created_by_subject?: string;
  approved_by_subject?: string;
  approval_note?: string;
  reviewed_config_version?: string;
  reviewed_yaml_sha256?: string;
  approved_at?: string;
  queued_by_subject?: string;
  queue_note?: string;
  target_collector_id?: string;
  queued_at?: string;
  deployed_at?: string;
  failed_at?: string;
  deployment_error?: string;
  created_at: string;
  updated_at: string;
}

export interface ContentPackOTelConfigCandidateDetail extends ContentPackOTelConfigCandidate {
  sources: ContentPackOTelCollectorSourcePlan[];
  warnings?: string[];
  yaml: string;
}

export interface NetworkSourceConfig {
  source_type: 'snmp_poll' | 'snmp_trap' | 'syslog' | 'netflow' | 'ipfix' | 'sflow' | 'ssh_config' | 'netconf' | 'restconf' | 'vendor_api';
  collector_id: string;
  site: string;
  sender_address: string;
  stale_after_seconds: number;
}

export interface NetworkSource extends NetworkSourceConfig {
  id: string;
  tenant_id: string;
  target_id: string;
  state: string;
  observed_at?: string;
  last_contact_at?: string;
  queue_depth: number;
  lag_millis: number;
  collector_status: string;
  collector_heartbeat_at?: string;
}

export interface NetworkTelemetry {
  target_id: string;
  sources: NetworkSource[];
  source_types: string[];
  generated_at: string;
}

export interface ContentPackEdgeCollector {
  id: string;
  tenant_id: string;
  collector_id: string;
  kind: string;
  display_name?: string;
  endpoint?: string;
  version?: string;
  status: string;
  desired_config_version?: string;
  running_config_version?: string;
  token_last_four?: string;
  token_issued_at?: string;
  health?: Record<string, unknown>;
  last_error?: string;
  last_heartbeat_at?: string;
  created_at: string;
  updated_at: string;
}

function normalizePagination(meta: ServerPaginationMeta): PaginationMeta {
  return {
    total: meta.total,
    count: meta.count,
    limit: meta.limit,
    offset: meta.offset,
    nextOffset: meta.next_offset ?? null,
    prevOffset: meta.prev_offset ?? null,
  };
}

// ---- Phase 9 + 10 types ----------------------------------------------

export interface LoginResponse {
  token: string;
  expires_at: string;
  user_id: string;
  email: string;
  display_name?: string;
  roles: string[];
  permissions: string[];
}

export interface CurrentUser {
  user_id?: string;
  subject?: string;
  email?: string;
  display_name?: string;
  type?: string;
  auth_provider?: string;
  roles?: string[];
  groups?: string[];
  permissions?: string[];
}

export interface Permission {
  name: string;
  description: string;
  category: string;
}

export interface RoleWithPermissions {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  built_in?: boolean;
}

export type WidgetType =
  | "db_query"
  | "sys_resources"
  | "log_size"
  | "network_bytes";

export interface DashboardWidget {
  id: string;
  dashboard_id: string;
  title: string;
  widget_type: WidgetType;
  spec: Record<string, unknown>;
  node_ids: string[];
  refresh_seconds: number;
  sort_order: number;
}

export interface CustomDashboard {
  id: string;
  tenant_id: string;
  owner_id: string;
  name: string;
  description: string;
  layout: Record<string, unknown>;
  shared: boolean;
  created_at: string;
  updated_at: string;
  widgets?: DashboardWidget[];
}

export interface WidgetPayload {
  title: string;
  widget_type: WidgetType;
  spec: Record<string, unknown>;
  node_ids: string[];
  refresh_seconds: number;
  sort_order: number;
}

// ── Sprint 1 types ────────────────────────────────────────────────────────

export interface AgentUpdateResponse {
  node_id: string;
  job_id: string;
  message: string;
}

export interface BehavioralBaseline {
  id: string;
  tenant_id: string;
  node_id?: string;
  metric: string;
  window: string;
  mean: number;
  stddev: number;
  sample_count: number;
  created_at: string;
  updated_at: string;
}

export interface BehavioralAnomaly {
  id: string;
  tenant_id: string;
  baseline_id: string;
  node_id?: string;
  source_ip?: string;
  country_code?: string;
  asn?: string;
  metric: string;
  severity?: string;
  status?: string;
  reason?: string;
  observed_value: number;
  z_score: number;
  evidence?: Record<string, unknown>;
  resolved: boolean;
  resolved_at?: string;
  created_at: string;
  last_seen_at?: string;
}

export interface CorrelationRule {
  id: string;
  tenant_id: string;
  name: string;
  description?: string;
  event_types: string[];
  event_type: string;
  window_seconds: number;
  threshold: number;
  dimension: string;
  group_by: string[];
  suppression_seconds: number;
  conditions: CorrelationCondition[];
  condition_groups: CorrelationCondition[][];
  distinct_field: string;
  sequence_event_type: string;
  sequence_threshold: number;
  sequence_conditions: CorrelationCondition[];
  aggregate_field: string;
  aggregate_threshold: number;
  response_mode: 'alert_only' | 'create_proposal' | 'require_approval' | 'auto_temporary_block';
  response_ttl_seconds: number;
  response_scope: 'affected' | 'fleet';
  response_enforcement: 'firewall' | 'webserver' | 'both';
  enabled: boolean;
  severity: string;
  notification_policy: CorrelationNotificationPolicy;
  created_at: string;
  updated_at: string;
  yaml_spec?: string;
}

export interface CorrelationNotificationPolicy {
  email_recipients: string[];
  webhook_ids: string[];
  minimum_severity: string;
}

export interface CorrelationCondition {
  field: string;
  operator: 'eq' | 'neq' | 'contains' | 'gt' | 'gte' | 'lt' | 'lte';
  value: string | number;
}

export interface CreateCorrelationRulePayload {
  tenant_id: string;
  name: string;
  description?: string;
  event_types: string[];
  event_type: string;
  window_seconds: number;
  threshold: number;
  dimension: string;
  group_by: string[];
  suppression_seconds: number;
  conditions: CorrelationCondition[];
  condition_groups: CorrelationCondition[][];
  distinct_field: string;
  sequence_event_type: string;
  sequence_threshold: number;
  sequence_conditions: CorrelationCondition[];
  aggregate_field: string;
  aggregate_threshold: number;
  response_mode: 'alert_only' | 'create_proposal' | 'require_approval' | 'auto_temporary_block';
  response_ttl_seconds: number;
  response_scope: 'affected' | 'fleet';
  response_enforcement: 'firewall' | 'webserver' | 'both';
  enabled?: boolean;
  severity: string;
  notification_policy?: CorrelationNotificationPolicy;
  yaml_spec?: string;
}

export interface CommandACL {
  id: string;
  tenant_id: string;
  name: string;
  pattern: string;
  action: "allow" | "deny";
  roles: string[];
  role?: string;
  node_label_selector?: Record<string, unknown>;
  allow_commands?: string[];
  deny_commands?: string[];
  enabled?: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateCommandACLPayload {
  tenant_id: string;
  name: string;
  pattern: string;
  action: "allow" | "deny";
  roles: string[];
}

function normalizeCommandACL(acl: CommandACL): CommandACL {
  const denyCommands = acl.deny_commands ?? [];
  const allowCommands = acl.allow_commands ?? [];
  const action = acl.action ?? (denyCommands.length > 0 ? "deny" : "allow");
  const pattern =
    acl.pattern || (action === "deny" ? denyCommands[0] : allowCommands[0]) || "";
  const roles = acl.roles?.length ? acl.roles : acl.role ? [acl.role] : [];
  return {
    ...acl,
    pattern,
    action,
    roles,
    updated_at: acl.updated_at || acl.created_at,
  };
}

export interface ClusterMember {
  node_id: string;
  role: string;
  position: number;
  joined_at: string;
}

export interface ClusterRolloutSummary {
  id: string;
  template_version_id: string;
  wave_size: number;
  wave_strategy: string;
  health_gate: Record<string, unknown>;
  state: string;
  current_wave: number;
  created_at: string;
  updated_at: string;
}

export interface Cluster {
  id: string;
  tenant_id: string;
  name: string;
  provider: string;
  desired_size: number;
  role_plan: Record<string, unknown>;
  labels: Record<string, unknown>;
  failure_domain_strategy: string;
  state: string;
  template_id?: string;
  hypervisor_host_id?: string;
  members?: ClusterMember[];
  latest_rollout?: ClusterRolloutSummary;
  created_at: string;
  updated_at: string;
}

export interface ClusterRolloutWave {
  id: string;
  tenant_id: string;
  name: string;
  order: number;
  status: "pending" | "running" | "paused" | "done" | "aborted";
  node_count: number;
  done_count: number;
  started_at?: string;
  finished_at?: string;
  created_at: string;
  updated_at: string;
}

export interface UpdateClusterRolloutWavePayload {
  status?: "paused" | "running" | "aborted";
}

function mfaStringField(
  raw: Record<string, unknown>,
  ...keys: string[]
): string {
  for (const key of keys) {
    const value = raw[key];
    if (typeof value === "string" && value.trim() !== "") {
      return value;
    }
  }
  return "";
}

function normalizeMFAFactor(raw: unknown): MFAFactor {
  const item =
    raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const rawType = mfaStringField(item, "type", "factor_type").toLowerCase();
  const type: MFAFactor["type"] =
    rawType === "webauthn" || rawType === "recovery" ? rawType : "totp";
  return {
    id: mfaStringField(item, "id"),
    type,
    name: mfaStringField(item, "name", "label") || type.toUpperCase(),
    created_at: mfaStringField(item, "created_at"),
    last_used_at: mfaStringField(item, "last_used_at") || undefined,
  };
}

export interface MFAFactor {
  id: string;
  type: "totp" | "webauthn" | "recovery";
  name: string;
  created_at: string;
  last_used_at?: string;
}

export interface WebAuthnEnrollBeginResponse {
  challenge_id: string;
  options: unknown;
}

export interface TenantRemediationConfig {
  TenantID: string;
  MinApprovalSeverity: string;
  ChangeWindows: {
    days: number[];
    start_hour: number;
    end_hour: number;
    timezone?: string;
    label?: string;
  }[];
  CriticalOverride: boolean;
  CircuitBreakerWindowMin: number;
  CircuitBreakerFailPct: number;
  CircuitBreakerMinSamples: number;
  AutoBlockEnabled: boolean;
  AutoBlockMinConfidence: number;
  DefaultIPBlockScope: "affected" | "fleet";
  DefaultIPBlockTTLSeconds: 900 | 3600 | 86400;
  RequireCorroboratingThreatIntel: boolean;
  PatchRequiresApproval: boolean;
  UpdatedAt?: string;
}

export interface WorkerPoolStatus {
  workers: number;
  queue_depth: number;
  active: number;
  idle: number;
  jobs_processed_total: number;
  jobs_failed_total: number;
}

// ---- DLP / Data Classification types (Sprint 2) ---------------------------

export interface DataClassificationRule {
  id: string;
  tenant_id: string;
  name: string;
  pii_type: string;
  regex: string;
  severity: string;
  enabled: boolean;
  created_at: string;
}

export interface ColumnClassification {
  id: string;
  tenant_id: string;
  node_id: string;
  database_name: string;
  schema_name: string;
  table_name: string;
  column_name: string;
  pii_type?: string;
  encrypted?: boolean;
  encryption_kind?: string;
  min_value_length?: number;
  max_value_length?: number;
  sample_count?: number;
  last_scanned_at?: string;
}

export interface PIIFinding {
  id: string;
  tenant_id: string;
  severity: string;
  details?: string;
  resolved_at?: string;
  resolved_by?: string;
  created_at: string;
}

export interface CreateDLPRulePayload {
  tenant_id: string;
  name: string;
  pii_type: string;
  regex: string;
  severity: string;
}

// ---- Sprint 3: Compliance Evidence + Audit Reports + Frameworks -----------

export interface ComplianceEvidence {
  id: string;
  tenant_id: string;
  evidence_type: string;
  framework?: string;
  control_ref?: string;
  title: string;
  description?: string;
  file_path?: string;
  file_size_bytes?: number;
  mime_type?: string;
  checksum?: string;
  uploaded_by: string;
  uploaded_at: string;
  expires_at?: string;
  age_seconds?: number;
  freshness_status?: string;
  citation_ids?: string[];
}

export interface AuditReport {
  id: string;
  tenant_id: string;
  framework: string;
  period_start: string;
  period_end: string;
  status: string;
  pdf_path?: string;
  generated_by?: string;
  generated_at?: string;
}

export interface FrameworkControl {
  framework: string;
  control_id: string;
  title: string;
  description: string;
  applicability?: string;
}

export interface ControlCoverage {
  framework: string;
  control_id: string;
  title: string;
  applicability?: string;
  status: "PASS" | "PARTIAL" | "FAIL" | "NO_COVERAGE";
  nodes_checked: number;
  nodes_passing: number;
  nodes_failing: number;
  evidence_count: number;
  last_checked_at?: string;
}

export interface ControlPostureResponse {
  framework: string;
  tenant_id: string;
  period_start: string;
  period_end: string;
  generated_at: string;
  coverage: ControlCoverage[];
}

export interface CreateAuditReportPayload {
  tenant_id: string;
  framework: string;
  period_start: string;
  period_end: string;
}

export interface ComplianceReview {
  id: string;
  tenant_id: string;
  review_type: string;
  scheduled_for?: string;
  completed_at?: string;
  reviewed_by?: string;
  status: "pending" | "completed" | "overdue";
  notes?: string;
  recurrence?: string;
  created_at: string;
}

export interface CreateComplianceReviewPayload {
  tenant_id: string;
  review_type: string;
  scheduled_for?: string;
  recurrence?: string;
  notes?: string;
}

// ── Finacle integration (UC6) ────────────────────────────────────────────────
export type FinacleAuthMethod = "oauth2_client_credentials" | "basic";

export type FinacleShiftModel =
  | "3_shift"
  | "2_shift"
  | "branch_hours"
  | "always_on";

export interface FinacleConnection {
  id: string;
  tenant_id: string;
  host: string;
  auth_method: FinacleAuthMethod;
  credential_ref?: string;
  last_sync_at?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateFinacleConnectionPayload {
  tenant_id: string;
  host: string;
  auth_method: FinacleAuthMethod;
  credential_ref?: string;
}

export interface UpdateFinacleConnectionPayload {
  host?: string;
  auth_method?: FinacleAuthMethod;
  credential_ref?: string;
}

export interface FinacleConnectionTestResult {
  status: "ok" | "failed";
  message?: string;
  connection: FinacleConnection;
}

export interface FinacleShiftBand {
  name: string;
  start: string; // "HH:MM"
  end: string; // "HH:MM"
}

export interface FinacleShiftConfig {
  id: string;
  tenant_id: string;
  branch_id?: string;
  model: FinacleShiftModel;
  shifts: FinacleShiftBand[];
  grace_minutes: number;
  created_at: string;
  updated_at: string;
}

export interface CreateFinacleShiftConfigPayload {
  tenant_id: string;
  branch_id?: string;
  model: FinacleShiftModel;
  shifts: FinacleShiftBand[];
  grace_minutes: number;
}

export interface UpdateFinacleShiftConfigPayload {
  branch_id?: string;
  model?: FinacleShiftModel;
  shifts?: FinacleShiftBand[];
  grace_minutes?: number;
}

export interface FinacleProfile {
  id: string;
  tenant_id: string;
  finacle_uid: string;
  branch_id?: string;
  role?: string;
  shift_id?: string;
  status: string;
  last_rotated_at?: string;
}

export interface UpdateFinacleProfilePayload {
  branch_id?: string;
  role?: string;
  shift_id?: string;
  status?: string;
}

export interface FinacleShiftRotatePayload {
  tenant_id: string;
  shift_id: string;
  direction: "enable" | "disable";
}

export interface FinacleShiftRotateResponse {
  approval_path_job_id?: string;
  rotate_job_id?: string;
}
