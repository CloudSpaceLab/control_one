package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/amlservice"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/behavioral"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/config"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/connect"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/correlation"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/doris"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/eventbus"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/ipintel"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/llm"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/mfa"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/networkdevice"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/offlinebundle"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/secretbox"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/smallanalytics"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/threatintel"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/worker"
	"github.com/CloudSpaceLab/control_one/internal/compliance"
	"github.com/CloudSpaceLab/control_one/internal/detections"
	"github.com/CloudSpaceLab/control_one/internal/provisioning"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"
)

// Store defines persistence operations used by the server.
type Store interface {
	CreateTenant(context.Context, *storage.Tenant) (*storage.Tenant, error)
	ListTenants(context.Context, string, int, int) ([]storage.Tenant, int, error)
	GetTenant(context.Context, uuid.UUID) (*storage.Tenant, error)
	UpdateTenant(context.Context, uuid.UUID, string) (*storage.Tenant, error)
	DeleteTenant(context.Context, uuid.UUID) error
	EnsureTenant(context.Context, uuid.UUID, string) (*storage.Tenant, error)
	GetNodeByHostname(context.Context, uuid.UUID, string) (*storage.Node, error)
	GetNodeByMachineID(context.Context, uuid.UUID, string) (*storage.Node, error)
	CreateNode(context.Context, *storage.Node) (*storage.Node, error)
	UpdateNode(context.Context, *storage.Node) (*storage.Node, error)
	DeleteNode(context.Context, uuid.UUID) error
	RetireNode(context.Context, uuid.UUID) error
	ListNodes(context.Context, uuid.UUID, string, int, int) ([]storage.Node, int, error)
	FindNodesByPublicIP(context.Context, string) ([]storage.Node, error)
	GetNode(context.Context, uuid.UUID) (*storage.Node, error)
	SetNodeState(context.Context, uuid.UUID, string) error
	ResetNodeForReenrollment(context.Context, uuid.UUID) error
	SetNodeAuthToken(context.Context, uuid.UUID, string) error
	ValidateNodeToken(context.Context, string) (*storage.Node, error)
	TouchNodeHeartbeat(context.Context, uuid.UUID) (*storage.Node, error)
	MarkNodeFirstScan(context.Context, uuid.UUID) (*storage.Node, error)
	UpdateNodeLabels(context.Context, uuid.UUID, map[string]any) error
	ListEnrollmentPendingNodesOlderThan(context.Context, time.Time) ([]storage.Node, error)
	UpdateNodeAgentVersion(context.Context, uuid.UUID, string) error
	GetPendingAgentUpdateJob(context.Context, uuid.UUID) (*storage.Job, error)
	GetUserByExternalID(context.Context, string) (*storage.User, error)
	GetUser(context.Context, uuid.UUID) (*storage.User, error)
	ListUsers(context.Context, int, int) ([]storage.User, int, error)
	SetUserRoles(context.Context, uuid.UUID, []string) error
	ListUserRoles(context.Context, uuid.UUID) ([]string, error)
	ListGlobalUserRoles(context.Context, uuid.UUID) ([]string, error)
	GetGlobalRoleState(context.Context, uuid.UUID) (storage.GlobalRoleState, error)
	ReplaceGlobalRolesAuthorized(context.Context, uuid.UUID, uuid.UUID, string, []string) error
	ListRoles(context.Context) ([]storage.Role, error)
	ListJobs(context.Context, uuid.UUID, string, storage.JobStatus, int, int) ([]storage.Job, int, error)
	CreateJob(context.Context, *storage.Job, *storage.JobEvent) (*storage.Job, error)
	UpdateJobStatus(context.Context, uuid.UUID, storage.JobStatus, string, map[string]any) error
	GetJob(context.Context, uuid.UUID) (*storage.Job, error)
	ListJobEvents(context.Context, uuid.UUID) ([]storage.JobEvent, error)
	CreateComplianceResults(context.Context, []storage.ComplianceResult) error
	ListComplianceResults(context.Context, uuid.UUID) ([]storage.ComplianceResult, error)
	ListComplianceResultsFiltered(context.Context, storage.ComplianceResultFilter, int, int) ([]storage.ComplianceResult, int, error)
	ListProvisioningTemplates(context.Context, storage.ProvisioningTemplateFilter, int, int) ([]storage.ProvisioningTemplate, int, error)
	CreateProvisioningTemplate(context.Context, *storage.ProvisioningTemplate) (*storage.ProvisioningTemplate, error)
	GetProvisioningTemplate(context.Context, uuid.UUID) (*storage.ProvisioningTemplate, error)
	UpdateProvisioningTemplate(context.Context, uuid.UUID, storage.UpdateProvisioningTemplateParams) (*storage.ProvisioningTemplate, error)
	CreateProvisioningTemplateAssignment(context.Context, storage.CreateProvisioningTemplateAssignmentParams) (*storage.ProvisioningTemplateAssignment, error)
	GetProvisioningTemplateAssignment(context.Context, uuid.UUID) (*storage.ProvisioningTemplateAssignment, error)
	ListProvisioningTemplateAssignments(context.Context, uuid.UUID, int, int) ([]storage.ProvisioningTemplateAssignment, int, error)
	DeleteProvisioningTemplateAssignment(context.Context, uuid.UUID) error
	CreateProvisioningTemplateVersion(context.Context, storage.CreateTemplateVersionParams) (*storage.ProvisioningTemplateVersion, error)
	PromoteProvisioningTemplateVersion(context.Context, uuid.UUID, int) (*storage.ProvisioningTemplateVersion, error)
	GetProvisioningTemplateVersion(context.Context, uuid.UUID, int) (*storage.ProvisioningTemplateVersion, error)
	GetPromotedProvisioningTemplateVersion(context.Context, uuid.UUID) (*storage.ProvisioningTemplateVersion, error)
	ListProvisioningTemplateVersions(context.Context, uuid.UUID, int, int) ([]storage.ProvisioningTemplateVersion, int, error)
	CreateAuditLog(context.Context, *storage.AuditLog) (*storage.AuditLog, error)
	ListAuditLogs(context.Context, storage.AuditLogFilter, int, int) ([]storage.AuditLog, int, error)
	GetTeamSummary(context.Context, uuid.UUID, time.Time, time.Time) (*storage.TeamSummary, error)
	GetTeamAnalystMetrics(context.Context, uuid.UUID, time.Time, time.Time) ([]storage.TeamAnalystMetric, error)
	GetTeamTrends(context.Context, uuid.UUID, time.Time, time.Time, string) ([]storage.TeamTrendPoint, error)
	GetTeamActivityFeed(context.Context, uuid.UUID, time.Time, time.Time, uuid.UUID, int, int) ([]storage.TeamActivityItem, int, error)
	GetTeamCoverageGaps(context.Context, uuid.UUID) (*storage.TeamCoverageGaps, error)
	AssignCase(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, time.Time) error
	CaseAssignee(context.Context, uuid.UUID, uuid.UUID) (uuid.UUID, error)
	CaseMentionedUsers(context.Context, uuid.UUID, uuid.UUID) ([]uuid.UUID, error)
	ListTenantUsers(context.Context, uuid.UUID, string, int) ([]storage.TeamUser, error)
	CreateNotification(context.Context, storage.CreateNotificationParams) (*storage.Notification, error)
	ListNotifications(context.Context, storage.NotificationFilter, int, int) ([]storage.Notification, int, error)
	CountUnreadNotifications(context.Context, uuid.UUID, uuid.UUID) (int, error)
	MarkNotificationRead(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) error
	MarkAllNotificationsRead(context.Context, uuid.UUID, uuid.UUID) (int64, error)
	ListPolicies(context.Context, storage.PolicyFilter, int, int) ([]storage.Policy, int, error)
	GetPolicy(context.Context, uuid.UUID) (*storage.Policy, error)
	CreatePolicy(context.Context, storage.CreatePolicyParams) (*storage.Policy, error)
	UpdatePolicy(context.Context, uuid.UUID, storage.UpdatePolicyParams) (*storage.Policy, error)
	DeletePolicy(context.Context, uuid.UUID) error
	ListPolicyVersions(context.Context, uuid.UUID, int, int) ([]storage.PolicyVersion, int, error)
	GetPolicyVersion(context.Context, uuid.UUID, int) (*storage.PolicyVersion, error)
	GetPromotedPolicyVersion(context.Context, uuid.UUID) (*storage.PolicyVersion, error)
	CreatePolicyVersion(context.Context, storage.CreatePolicyVersionParams) (*storage.PolicyVersion, error)
	PromotePolicyVersion(context.Context, uuid.UUID, int) (*storage.PolicyVersion, error)
	ListRollouts(context.Context, uuid.UUID, int, int) ([]storage.TemplateRollout, int, error)
	GetRollout(context.Context, uuid.UUID) (*storage.TemplateRollout, error)
	CreateRollout(context.Context, storage.CreateRolloutParams) (*storage.TemplateRollout, error)
	UpdateRollout(context.Context, uuid.UUID, storage.UpdateRolloutParams) (*storage.TemplateRollout, error)
	ListTelemetryMetrics(context.Context, storage.TelemetryMetricFilter, int, int) ([]storage.TelemetryMetric, int, error)
	ListTelemetryLogs(context.Context, storage.TelemetryLogFilter, int, int) ([]storage.TelemetryLog, int, error)
	CreateTelemetryMetrics(context.Context, []storage.CreateTelemetryMetricParams) error
	CreateTelemetryLogs(context.Context, []storage.CreateTelemetryLogParams) error
	GetComplianceAggregation(context.Context, storage.ComplianceResultFilter) (*storage.ComplianceAggregation, error)
	GetComplianceTrends(context.Context, storage.ComplianceResultFilter, int) ([]storage.ComplianceTrend, error)
	GetRemediationScript(context.Context, string, string) (*storage.RemediationScript, error)
	GetRemediationScriptByID(context.Context, uuid.UUID) (*storage.RemediationScript, error)
	ListRemediationScripts(context.Context, string, string, int, int) ([]storage.RemediationScript, int, error)
	CreateRemediationScript(context.Context, storage.CreateRemediationScriptParams) (*storage.RemediationScript, error)
	UpdateRemediationScript(context.Context, uuid.UUID, storage.UpdateRemediationScriptParams) (*storage.RemediationScript, error)
	ListWebhooks(context.Context, uuid.UUID, *bool, int, int) ([]storage.Webhook, int, error)
	ListWebhooksByEvent(context.Context, uuid.UUID, string) ([]storage.Webhook, error)
	GetEnabledWebhooksForEvent(context.Context, string) ([]storage.Webhook, error)
	CreateWebhook(context.Context, storage.CreateWebhookParams) (*storage.Webhook, error)
	GetWebhook(context.Context, uuid.UUID) (*storage.Webhook, error)
	UpdateWebhook(context.Context, uuid.UUID, storage.UpdateWebhookParams) (*storage.Webhook, error)
	DeleteWebhook(context.Context, uuid.UUID) error
	ListWebhookDeliveries(context.Context, uuid.UUID, *string, int, int) ([]storage.WebhookDelivery, int, error)
	RecordWebhookDelivery(context.Context, storage.WebhookDelivery) error
	GetRetentionPolicy(context.Context, uuid.UUID, string) (*storage.TelemetryRetentionPolicy, error)
	ListRetentionPolicies(context.Context, uuid.UUID, int, int) ([]storage.TelemetryRetentionPolicy, int, error)
	CreateRetentionPolicy(context.Context, storage.CreateRetentionPolicyParams) (*storage.TelemetryRetentionPolicy, error)
	DeleteExpiredTelemetry(context.Context, uuid.UUID, string) (int64, error)
	ListSecretGroups(context.Context, uuid.UUID, int, int) ([]storage.SecretGroup, int, error)
	GetSecretGroup(context.Context, uuid.UUID) (*storage.SecretGroup, error)
	CreateSecretGroup(context.Context, storage.CreateSecretGroupParams) (*storage.SecretGroup, error)
	DeleteSecretGroup(context.Context, uuid.UUID) error
	UpdateSecretGroupSyncStatus(context.Context, uuid.UUID, string, error) error
	ListSecretSyncs(context.Context, uuid.UUID, int, int) ([]storage.SecretSync, int, error)
	ListEntitlements(context.Context, storage.EntitlementFilter, int, int) ([]storage.AccessEntitlement, int, error)
	GetEntitlement(context.Context, uuid.UUID) (*storage.AccessEntitlement, error)
	CreateEntitlement(context.Context, storage.CreateEntitlementParams) (*storage.AccessEntitlement, error)
	UpdateEntitlement(context.Context, uuid.UUID, storage.UpdateEntitlementParams) (*storage.AccessEntitlement, error)
	DeleteEntitlement(context.Context, uuid.UUID) error
	RecordAccessSync(context.Context, uuid.UUID, uuid.UUID, string, string, string, int, int, int, error) error
	CreateSessionRecording(context.Context, storage.CreateSessionRecordingParams) (*storage.SessionRecording, error)
	GetSessionRecording(context.Context, uuid.UUID) (*storage.SessionRecording, error)
	ListSessionRecordings(context.Context, storage.ListSessionRecordingsParams, int, int) ([]storage.SessionRecording, int, error)
	UpdateSessionRecording(context.Context, uuid.UUID, storage.UpdateSessionRecordingParams) (*storage.SessionRecording, error)
	CreateSessionEvent(context.Context, uuid.UUID, string, time.Time, map[string]any) (*storage.SessionEvent, error)
	ListSessionEvents(context.Context, uuid.UUID, int, int) ([]storage.SessionEvent, int, error)
	CreateEnrollmentToken(context.Context, storage.CreateEnrollmentTokenParams) (*storage.EnrollmentToken, error)
	GetEnrollmentToken(context.Context, uuid.UUID) (*storage.EnrollmentToken, error)
	GetEnrollmentTokenByHash(context.Context, string) (*storage.EnrollmentToken, error)
	ListEnrollmentTokens(context.Context, uuid.UUID, int, int) ([]storage.EnrollmentToken, int, error)
	RevokeEnrollmentToken(context.Context, uuid.UUID) error
	IncrementEnrollmentCount(context.Context, uuid.UUID) error
	CreateFleetEnrollmentResult(context.Context, *storage.FleetEnrollmentResult) error
	ListFleetEnrollmentResults(context.Context, uuid.UUID) ([]storage.FleetEnrollmentResult, error)
	CreatePolicyAssignment(context.Context, storage.CreatePolicyAssignmentParams) (*storage.PolicyAssignment, error)
	GetPolicyAssignment(context.Context, uuid.UUID) (*storage.PolicyAssignment, error)
	ListPolicyAssignments(context.Context, uuid.UUID, int, int) ([]storage.PolicyAssignment, int, error)
	DeletePolicyAssignment(context.Context, uuid.UUID) error
	GetEffectivePolicies(context.Context, uuid.UUID, uuid.UUID) ([]storage.PolicyWithVersion, error)
	GetLatestComplianceResultForRule(context.Context, uuid.UUID, string) (*storage.ComplianceResult, error)
	UpdateComplianceResultVerification(context.Context, uuid.UUID, bool, *uuid.UUID) error
	UpdateComplianceResultRollback(context.Context, uuid.UUID, uuid.UUID) error
	AcquireRemediationLease(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, time.Duration) (*storage.RemediationLease, error)
	ReleaseRemediationLease(context.Context, uuid.UUID) error
	CountTenantLeases(context.Context, uuid.UUID) (int, error)
	GetTenantRemediationConfig(context.Context, uuid.UUID) (*storage.TenantRemediationConfig, error)
	UpsertTenantRemediationConfig(context.Context, storage.TenantRemediationConfig) (*storage.TenantRemediationConfig, error)
	CreateRemediationApproval(context.Context, storage.CreateRemediationApprovalParams) (*storage.RemediationApproval, error)
	GetRemediationApproval(context.Context, uuid.UUID) (*storage.RemediationApproval, error)
	ListRemediationApprovals(context.Context, storage.ListRemediationApprovalsFilter, int, int) ([]storage.RemediationApproval, int, error)
	ResolveRemediationApproval(context.Context, uuid.UUID, storage.ApprovalStatus, uuid.UUID) (*storage.RemediationApproval, error)
	ExpireRemediationApprovals(context.Context, time.Time) (int, error)
	GetCircuitBreakerState(context.Context, uuid.UUID, string) (*storage.RemediationCircuitBreakerState, error)
	TripCircuitBreaker(context.Context, uuid.UUID, string, string) (*storage.RemediationCircuitBreakerState, error)
	AckCircuitBreaker(context.Context, uuid.UUID, string, uuid.UUID) (*storage.RemediationCircuitBreakerState, error)
	RemediationFailRate(context.Context, uuid.UUID, string, time.Duration) (*storage.RemediationFailRate, error)
	CreateCluster(context.Context, storage.CreateClusterParams) (*storage.Cluster, error)
	ListClusters(context.Context, uuid.UUID, int, int) ([]storage.Cluster, int, error)
	GetClusterByID(context.Context, uuid.UUID) (*storage.Cluster, error)
	GetClusterByName(context.Context, uuid.UUID, string) (*storage.Cluster, error)
	UpdateCluster(context.Context, uuid.UUID, storage.UpdateClusterParams) (*storage.Cluster, error)
	DeleteCluster(context.Context, uuid.UUID) error
	CountClustersByTenant(context.Context, uuid.UUID) (int, error)
	AddClusterMember(context.Context, uuid.UUID, uuid.UUID, string, int) (*storage.ClusterMember, error)
	RemoveClusterMember(context.Context, uuid.UUID, uuid.UUID) error
	ListClusterMembers(context.Context, uuid.UUID) ([]storage.ClusterMember, error)
	CreateClusterRollout(context.Context, storage.CreateClusterRolloutParams) (*storage.ClusterRollout, error)
	GetClusterRolloutByID(context.Context, uuid.UUID) (*storage.ClusterRollout, error)
	ListClusterRollouts(context.Context, uuid.UUID, int, int) ([]storage.ClusterRollout, int, error)
	UpdateClusterRollout(context.Context, uuid.UUID, storage.UpdateClusterRolloutParams) (*storage.ClusterRollout, error)
	DeleteClusterRollout(context.Context, uuid.UUID) error
	// Node cert rotation + history (Worktree B).
	RotateNodeCertificate(context.Context, uuid.UUID, string) (*storage.NodeCertHistory, error)
	GetNodeCertHistory(context.Context, uuid.UUID) ([]storage.NodeCertHistory, error)
	LatestNodeCertHistory(context.Context, uuid.UUID) (*storage.NodeCertHistory, error)
	// Cluster LB registration + label propagation (Worktree E).
	CreateClusterLBRegistration(context.Context, storage.CreateClusterLBRegistrationParams) (*storage.ClusterLBRegistration, error)
	MarkClusterLBRegistrationDeregistered(context.Context, uuid.UUID, uuid.UUID, string) error
	ListClusterLBRegistrationsForNode(context.Context, uuid.UUID) ([]storage.ClusterLBRegistration, error)
	ListClusterLBRegistrationsForCluster(context.Context, uuid.UUID) ([]storage.ClusterLBRegistration, error)
	PropagateClusterLabelsToNode(context.Context, uuid.UUID, uuid.UUID) error
	// Cluster rollout waves (Worktree D).
	CreateClusterRolloutWave(context.Context, storage.CreateClusterRolloutWaveParams) (*storage.ClusterRolloutWave, error)
	GetClusterRolloutWave(context.Context, uuid.UUID) (*storage.ClusterRolloutWave, error)
	GetClusterRolloutWaveByNumber(context.Context, uuid.UUID, int) (*storage.ClusterRolloutWave, error)
	ListClusterRolloutWaves(context.Context, uuid.UUID) ([]storage.ClusterRolloutWave, error)
	UpdateClusterRolloutWave(context.Context, uuid.UUID, storage.UpdateClusterRolloutWaveParams) (*storage.ClusterRolloutWave, error)
	// Provider credentials + hypervisor hosts (multi-host provisioning).
	CreateProviderCredential(context.Context, storage.CreateProviderCredentialParams) (*storage.ProviderCredential, error)
	UpdateProviderCredential(context.Context, uuid.UUID, storage.UpdateProviderCredentialParams) (*storage.ProviderCredential, error)
	GetProviderCredential(context.Context, uuid.UUID) (*storage.ProviderCredential, error)
	ListProviderCredentials(context.Context, uuid.UUID, string, int, int) ([]storage.ProviderCredential, int, error)
	DeleteProviderCredential(context.Context, uuid.UUID) error
	CreateHypervisorHost(context.Context, storage.CreateHypervisorHostParams) (*storage.HypervisorHost, error)
	GetHypervisorHost(context.Context, uuid.UUID) (*storage.HypervisorHost, error)
	ListHypervisorHosts(context.Context, uuid.UUID, string, int, int) ([]storage.HypervisorHost, int, error)
	UpdateHypervisorHost(context.Context, uuid.UUID, storage.UpdateHypervisorHostParams) (*storage.HypervisorHost, error)
	RecordHypervisorHostHealth(context.Context, uuid.UUID, string, string) (*storage.HypervisorHost, error)
	DeleteHypervisorHost(context.Context, uuid.UUID) error
	// Port + log monitoring rules.
	CreatePortRule(context.Context, storage.CreatePortRuleParams) (*storage.PortMonitoringRule, error)
	GetPortRule(context.Context, uuid.UUID) (*storage.PortMonitoringRule, error)
	ListPortRules(context.Context, storage.PortRuleFilter, int, int) ([]storage.PortMonitoringRule, int, error)
	UpdatePortRule(context.Context, uuid.UUID, storage.UpdatePortRuleParams) (*storage.PortMonitoringRule, error)
	DeletePortRule(context.Context, uuid.UUID) error
	CreateLogRule(context.Context, storage.CreateLogRuleParams) (*storage.LogMonitoringRule, error)
	GetLogRule(context.Context, uuid.UUID) (*storage.LogMonitoringRule, error)
	ListLogRules(context.Context, storage.LogRuleFilter, int, int) ([]storage.LogMonitoringRule, int, error)
	UpdateLogRule(context.Context, uuid.UUID, storage.UpdateLogRuleParams) (*storage.LogMonitoringRule, error)
	DeleteLogRule(context.Context, uuid.UUID) error
	ListEnabledRulesForNode(context.Context, uuid.UUID, map[string]any) ([]storage.PortMonitoringRule, []storage.LogMonitoringRule, error)
	// Metric threshold rules.
	CreateMetricThresholdRule(context.Context, storage.CreateMetricThresholdRuleParams) (*storage.MetricThresholdRule, error)
	GetMetricThresholdRule(context.Context, uuid.UUID) (*storage.MetricThresholdRule, error)
	ListMetricThresholdRules(context.Context, storage.MetricThresholdRuleFilter, int, int) ([]storage.MetricThresholdRule, int, error)
	ListEnabledMetricThresholdRules(context.Context, uuid.UUID) ([]storage.MetricThresholdRule, error)
	UpdateMetricThresholdRule(context.Context, uuid.UUID, storage.UpdateMetricThresholdRuleParams) (*storage.MetricThresholdRule, error)
	DeleteMetricThresholdRule(context.Context, uuid.UUID) error
	CountMetricValueInWindow(context.Context, uuid.UUID, uuid.UUID, string, string, float64, float64) (int, error)
	// Dashboard events.
	CreateSecurityEvent(context.Context, storage.CreateSecurityEventParams) (*storage.SecurityEvent, error)
	ListSecurityEvents(context.Context, storage.SecurityEventFilter, int, int) ([]storage.SecurityEvent, int, error)
	CountSecurityEvents(context.Context, storage.SecurityEventFilter) (storage.SecurityEventCounts, error)
	GetSecurityEventSeries(context.Context, uuid.UUID, time.Time, string) ([]storage.SecurityEventPoint, error)
	CreateHealthIncident(context.Context, storage.CreateHealthIncidentParams) (*storage.HealthIncident, error)
	ResolveHealthIncident(context.Context, uuid.UUID) error
	CountOpenHealthIncidents(context.Context, uuid.UUID) (storage.SecurityEventCounts, error)
	CreateRuleTrigger(context.Context, storage.CreateRuleTriggerParams) (*storage.RuleTrigger, error)
	CountRuleTriggersSince(context.Context, uuid.UUID, time.Time) (map[string]int, error)
	CountRuleTriggersBetween(context.Context, uuid.UUID, time.Time, time.Time) (map[string]int, error)
	CountRemediationsSince(context.Context, uuid.UUID, time.Time, time.Time) (int, error)
	// Alerts.
	CreateAlert(context.Context, storage.CreateAlertParams) (*storage.Alert, error)
	UpdateOpenAlertOccurrence(context.Context, storage.CreateAlertParams) (*storage.Alert, error)
	GetAlert(context.Context, uuid.UUID) (*storage.Alert, error)
	ListAlerts(context.Context, storage.AlertFilter, int, int) ([]storage.Alert, int, error)
	AckAlert(context.Context, uuid.UUID, uuid.UUID) error
	ApproveAlert(context.Context, uuid.UUID, uuid.UUID, map[string]any) error
	UpdateAlertDisposition(context.Context, uuid.UUID, storage.UpdateAlertDispositionParams) (*storage.Alert, error)
	// Access requests.
	CreateAccessRequest(context.Context, storage.CreateAccessRequestParams) (*storage.AccessRequest, error)
	GetAccessRequest(context.Context, uuid.UUID) (*storage.AccessRequest, error)
	ListAccessRequests(context.Context, storage.AccessRequestFilter, int, int) ([]storage.AccessRequest, int, error)
	DecideAccessRequest(context.Context, uuid.UUID, string, uuid.UUID, string, *time.Time) (*storage.AccessRequest, error)
	// SSH CA + certs.
	CreateSSHCA(context.Context, storage.CreateSSHCAParams) (*storage.SSHCA, error)
	GetActiveSSHCA(context.Context, uuid.UUID) (*storage.SSHCA, error)
	CreateIssuedCert(context.Context, storage.CreateIssuedCertParams) (*storage.IssuedCert, error)
	NextCertSerial(context.Context, uuid.UUID) (int64, error)
	ListIssuedCerts(context.Context, uuid.UUID, int, int) ([]storage.IssuedCert, int, error)
	// Command ACL.
	CreateCommandACL(context.Context, storage.CreateCommandACLParams) (*storage.CommandACL, error)
	GetCommandACL(context.Context, uuid.UUID) (*storage.CommandACL, error)
	ListCommandACLs(context.Context, uuid.UUID, int, int) ([]storage.CommandACL, int, error)
	DeleteCommandACL(context.Context, uuid.UUID) error
	// Correlation + behavioral.
	CreateCorrelationRule(context.Context, storage.CreateCorrelationRuleParams) (*storage.CorrelationRule, error)
	UpdateCorrelationRule(context.Context, uuid.UUID, uuid.UUID, storage.CreateCorrelationRuleParams) (*storage.CorrelationRule, error)
	GetCorrelationRule(context.Context, uuid.UUID, uuid.UUID) (*storage.CorrelationRule, error)
	ListCorrelationRules(context.Context, uuid.UUID) ([]storage.CorrelationRule, error)
	DeleteCorrelationRule(context.Context, uuid.UUID, uuid.UUID) error
	UpsertBehavioralBaseline(context.Context, uuid.UUID, *uuid.UUID, string, string, map[string]any, int) error
	ListBehavioralBaselines(context.Context, uuid.UUID, uuid.UUID) ([]storage.BehavioralBaseline, error)
	CreatePortObservation(context.Context, storage.CreatePortObservationParams) error
	AggregatePortObservations(context.Context, uuid.UUID, time.Time) ([]storage.PortObservationStats, error)
	// MFA.
	CreateMFAFactor(context.Context, storage.CreateMFAFactorParams) (*storage.MFAFactor, error)
	UpsertMFARecoveryFactor(context.Context, uuid.UUID, string, []byte, []byte) (*storage.MFAFactor, error)
	GetMFAFactor(context.Context, uuid.UUID) (*storage.MFAFactor, error)
	ListMFAFactors(context.Context, uuid.UUID) ([]storage.MFAFactor, error)
	DisableMFAFactor(context.Context, uuid.UUID) error
	EnableMFAFactor(context.Context, uuid.UUID, string) error
	RecordMFAUse(context.Context, uuid.UUID, int64) error
	UpdateMFAFactorSecretIfSignCount(context.Context, uuid.UUID, []byte, []byte, int64, int64) (bool, error)
	CreateStepUpChallenge(context.Context, uuid.UUID, string, string, []byte, time.Duration) (*storage.StepUpChallenge, error)
	ConsumeStepUpChallenge(context.Context, uuid.UUID) (*storage.StepUpChallenge, error)
	// Threat-intel feeds (operator-managed).
	CreateThreatFeed(context.Context, storage.CreateThreatFeedParams) (*storage.ThreatFeed, error)
	GetThreatFeed(context.Context, uuid.UUID) (*storage.ThreatFeed, error)
	ListThreatFeeds(context.Context, storage.ThreatFeedFilter) ([]storage.ThreatFeed, error)
	UpdateThreatFeed(context.Context, uuid.UUID, storage.UpdateThreatFeedParams) (*storage.ThreatFeed, error)
	DeleteThreatFeed(context.Context, uuid.UUID) error
	RecordThreatFeedRefresh(context.Context, uuid.UUID, string, string, int) error
	// Event ingest journal + hourly rollup.
	RecordEventIngest(context.Context, storage.CreateEventIngestBatchParams) (uuid.UUID, error)
	MarkEventIngestStatus(context.Context, uuid.UUID, string, string, string) error
	MarkEventIngestLocalComplete(context.Context, uuid.UUID, []byte, int) error
	PendingEventIngestBatches(context.Context, time.Duration, int) ([]storage.EventIngestBatch, error)
	PruneAcceptedEventIngestBatches(context.Context, time.Duration) (int64, error)
	IncrementHourlyRollup(context.Context, uuid.UUID, *uuid.UUID, string, time.Time, int64, int64, int64, string) error
	QueryHourlyRollup(context.Context, uuid.UUID, time.Time, time.Time) ([]storage.HourlyRollupRow, error)
	// Tenant event-filter policy (smart capture knobs + forensic mode).
	GetTenantEventFilters(context.Context, uuid.UUID) (*storage.TenantEventFilters, error)
	UpsertTenantEventFilters(context.Context, storage.TenantEventFilters) error
	// Behavioural anomaly baselines + first-seen registries (Phase F).
	UpsertKnownDestination(context.Context, uuid.UUID, string) (storage.UpsertKnownDestinationResult, error)
	UpsertKnownExeHash(context.Context, uuid.UUID, string, string, int64, *uuid.UUID) (storage.UpsertKnownExeHashResult, error)
	GetConnectionDurationBaseline(context.Context, uuid.UUID, string, int) (*storage.ConnectionDurationBaseline, error)
	GetConnectionBytesBaseline(context.Context, uuid.UUID, string, int) (*storage.ConnectionBytesBaseline, error)
	UpsertKnownQueryHash(context.Context, uuid.UUID, string, string, string, string, string, int64, int64) (storage.UpsertKnownQueryHashResult, error)
	// Local + LDAP auth — bcrypt-hashed passwords, opaque session tokens,
	// and granular RBAC permission catalog. Phase 9.
	CreateLocalUser(context.Context, storage.CreateLocalUserParams) (*storage.LocalUser, error)
	VerifyLocalUserPassword(context.Context, string, string) (*storage.LocalUser, error)
	GetLocalUserByEmail(context.Context, string) (*storage.LocalUser, error)
	SetUserPassword(context.Context, uuid.UUID, string) error
	SetUserDisabled(context.Context, uuid.UUID, bool) error
	MarkLoginSuccess(context.Context, uuid.UUID) error
	IssueSession(context.Context, uuid.UUID, time.Duration, string, string) (*storage.Session, error)
	ValidateSessionToken(context.Context, string) (*storage.Session, *storage.LocalUser, error)
	RevokeSession(context.Context, uuid.UUID) error
	RevokeAllSessionsForUser(context.Context, uuid.UUID) error
	PurgeExpiredSessions(context.Context, time.Duration) (int64, error)
	ListPermissions(context.Context) ([]storage.Permission, error)
	ListRolesWithPermissions(context.Context) ([]storage.RolePermissions, error)
	SetRolePermissions(context.Context, uuid.UUID, []string) error
	CreateCustomRole(context.Context, string, string, []string) (*storage.RolePermissions, error)
	DeleteRoleByID(context.Context, uuid.UUID) error
	GetUserPermissions(context.Context, uuid.UUID) ([]string, error)
	// Custom dashboards (Phase 10).
	CreateDashboard(context.Context, uuid.UUID, uuid.UUID, string, string, bool) (*storage.CustomDashboard, error)
	ListDashboardsForUser(context.Context, uuid.UUID, uuid.UUID) ([]storage.CustomDashboard, error)
	GetDashboard(context.Context, uuid.UUID, uuid.UUID) (*storage.CustomDashboard, error)
	UpdateDashboard(context.Context, uuid.UUID, uuid.UUID, string, string, bool, json.RawMessage) error
	DeleteDashboard(context.Context, uuid.UUID, uuid.UUID) error
	CreateWidget(context.Context, storage.DashboardWidget) (*storage.DashboardWidget, error)
	UpdateWidget(context.Context, storage.DashboardWidget) error
	DeleteWidget(context.Context, uuid.UUID) error
	// Executive Risk Dashboard metrics (Phase 0)
	GetMTTDMetrics(context.Context, uuid.UUID, string, time.Time) (*storage.MTTDMetrics, error)
	GetMTTRMetrics(context.Context, uuid.UUID, string, time.Time) (*storage.MTTRMetrics, error)
	GetRemediationVelocity(context.Context, uuid.UUID, int) (*storage.RemediationVelocity, error)
	GetFindingAging(context.Context, uuid.UUID, string) (*storage.FindingAging, error)
	CalculateRiskScore(context.Context, uuid.UUID) (*storage.RiskScore, error)
	GetRiskScoreHistory(context.Context, uuid.UUID, int) ([]storage.RiskScorePoint, error)
	GetRemediationVelocityHistory(context.Context, uuid.UUID, int) ([]storage.RemediationVelocityPoint, error)
	GetComplianceByFramework(context.Context, uuid.UUID) ([]storage.FrameworkComplianceSummary, error)
	// Data classification / DLP (Sprint 2).
	ListDataClassificationRules(context.Context, uuid.UUID) ([]storage.DataClassificationRule, error)
	CreateDataClassificationRule(context.Context, *storage.DataClassificationRule) (*storage.DataClassificationRule, error)
	DeleteDataClassificationRule(context.Context, uuid.UUID) error
	UpsertColumnClassification(context.Context, *storage.ColumnClassification) (*storage.ColumnClassification, error)
	ListColumnClassifications(context.Context, uuid.UUID, int, int) ([]storage.ColumnClassification, int, error)
	ListPIIFindings(context.Context, uuid.UUID, *bool, int, int) ([]storage.PIIFinding, int, error)
	ResolvePIIFinding(context.Context, uuid.UUID, uuid.UUID) error
	CreatePIIFinding(context.Context, *storage.PIIFinding) (*storage.PIIFinding, error)
	// Compliance evidence + audit reports (Sprint 3).
	CreateComplianceEvidence(context.Context, *storage.ComplianceEvidence) (*storage.ComplianceEvidence, error)
	ListComplianceEvidence(context.Context, uuid.UUID, string, string, int, int) ([]storage.ComplianceEvidence, int, error)
	GetComplianceEvidence(context.Context, uuid.UUID) (*storage.ComplianceEvidence, error)
	DeleteComplianceEvidence(context.Context, uuid.UUID) error
	CreateAuditReport(context.Context, *storage.AuditReport) (*storage.AuditReport, error)
	ListAuditReports(context.Context, uuid.UUID, int, int) ([]storage.AuditReport, int, error)
	GetAuditReport(context.Context, uuid.UUID) (*storage.AuditReport, error)
	UpdateAuditReportStatus(context.Context, uuid.UUID, string, *string, *time.Time) error
	// Compliance framework control mappings + coverage (PR 1).
	ListControlMappings(context.Context, string) ([]storage.ControlMappingRow, error)
	GetControlCoverage(context.Context, uuid.UUID, string, time.Time, time.Time) ([]storage.ControlCoverage, error)
	CountResultsForReport(context.Context, uuid.UUID, string, time.Time, time.Time) (int, int, error)
	GetPerNodeMatrix(context.Context, uuid.UUID, string, time.Time, time.Time, int) ([]storage.NodeControlRow, error)
	// Heartbeat-driven inventory + firewall state (PR 2).
	ReplaceNodePackages(context.Context, uuid.UUID, []storage.NodePackage) error
	ListNodePackages(context.Context, uuid.UUID) ([]storage.NodePackage, error)
	ReplaceNodeAppDependencies(context.Context, uuid.UUID, uuid.UUID, []storage.NodeAppDependency) error
	ListNodeAppDependencies(context.Context, uuid.UUID) ([]storage.NodeAppDependency, error)
	UpsertVulnerabilityFindings(context.Context, []storage.VulnerabilityFinding) error
	ReconcileVulnerabilityFindings(context.Context, storage.ReconcileVulnerabilityFindingsParams) (int64, error)
	ListNodeVulnerabilityFindings(context.Context, storage.VulnerabilityFindingFilter, int, int) ([]storage.VulnerabilityFinding, int, error)
	GetNodeInventorySync(context.Context, uuid.UUID) (*storage.NodeInventorySync, error)
	UpsertNodeInventorySync(context.Context, storage.NodeInventorySync) error
	TouchNodeInventorySync(context.Context, uuid.UUID, string) (int64, error)
	UpsertNodeFirewallState(context.Context, storage.NodeFirewallState) error
	GetNodeFirewallState(context.Context, uuid.UUID) (*storage.NodeFirewallState, error)
	// Listening-services inventory (Phase 1 of /round-up knowledge graph).
	ReplaceNodeServices(context.Context, uuid.UUID, uuid.UUID, []storage.NodeService) error
	ListNodeServicesForNode(context.Context, uuid.UUID) ([]storage.NodeService, error)
	ListNodeServicesForTenant(context.Context, uuid.UUID) ([]storage.NodeService, error)
	// Ask AI LLM config (Phase 2).
	GetAIConfig(context.Context, uuid.UUID) (*storage.AIConfig, error)
	UpsertAIConfig(context.Context, storage.AIConfig) error
	// Network security — operator-driven IP blocks fanned out to per-node rules (PR 3).
	CreateNodeFirewallRule(context.Context, storage.NodeFirewallRuleInsert) (*storage.NodeFirewallRule, error)
	SetNodeFirewallRuleJobID(context.Context, uuid.UUID, uuid.UUID) error
	MarkNodeFirewallRuleApplied(context.Context, uuid.UUID) error
	MarkNodeFirewallRuleFailed(context.Context, uuid.UUID, string) error
	MarkNodeFirewallRuleRemoved(context.Context, uuid.UUID) error
	ListPendingNodeFirewallRules(context.Context, uuid.UUID) ([]storage.NodeFirewallRule, error)
	ListNodeFirewallRulesForEntityAction(context.Context, uuid.UUID) ([]storage.NodeFirewallRule, error)
	ListActiveBlocks(context.Context, uuid.UUID, int, int, bool) ([]storage.ActiveBlock, error)
	GetNodeFirewallRuleByJobID(context.Context, uuid.UUID) (*storage.NodeFirewallRule, error)
	// Agent self-update rollout (PR 4a).
	GetAgentRolloutState(context.Context, uuid.UUID) (*storage.AgentRolloutState, error)
	UpsertAgentRolloutState(context.Context, uuid.UUID, storage.AgentRolloutUpdate) (*storage.AgentRolloutState, error)
	// Patch management — fleet OS package patching (PR 4).
	CreatePatchDeployment(context.Context, storage.PatchDeployment) (*storage.PatchDeployment, error)
	ListPatchDeployments(context.Context, uuid.UUID, int, int) ([]storage.PatchDeployment, error)
	GetPatchDeployment(context.Context, uuid.UUID) (*storage.PatchDeployment, error)
	UpdatePatchDeploymentStatus(context.Context, uuid.UUID, string, bool) error
	CreateNodePatchState(context.Context, storage.NodePatchState) (*storage.NodePatchState, error)
	SetNodePatchStateJobID(context.Context, uuid.UUID, uuid.UUID) error
	MarkNodePatchApplied(context.Context, uuid.UUID, int, string) error
	MarkNodePatchFailed(context.Context, uuid.UUID, string, string) error
	ListPendingNodePatchStates(context.Context, uuid.UUID) ([]storage.NodePatchState, error)
	ListNodePatchStatesForDeployment(context.Context, uuid.UUID) ([]storage.NodePatchState, error)
	GetNodePatchStateByJobID(context.Context, uuid.UUID) (*storage.NodePatchState, error)
	// Patch approvals — D1 proper approve→dispatch loop (S4 row 8).
	CreatePatchApproval(context.Context, storage.CreatePatchApprovalParams) (*storage.PatchApproval, error)
	GetPatchApproval(context.Context, uuid.UUID) (*storage.PatchApproval, error)
	ListPatchApprovals(context.Context, storage.ListPatchApprovalsFilter, int, int) ([]storage.PatchApproval, int, error)
	ResolvePatchApproval(context.Context, uuid.UUID, storage.ApprovalStatus, uuid.UUID) (*storage.PatchApproval, error)
	ExpirePatchApprovals(context.Context, time.Time) (int, error)
	// Predictive server downtime — Use Case 5.
	GetNodeHealthScore(context.Context, uuid.UUID) (*storage.NodeHealthScore, error)
	UpsertNodeHealthScore(context.Context, storage.UpsertNodeHealthScoreParams) (*storage.NodeHealthScore, error)
	ListAtRiskNodes(context.Context, uuid.UUID, int) ([]storage.AtRiskNodeRow, error)
	// Patch management — Wave C (proxy / airgapped / Squid / windows).
	GetNodePatchConfig(context.Context, uuid.UUID) (*storage.NodePatchConfig, error)
	UpsertNodePatchConfig(context.Context, storage.NodePatchConfig) (*storage.NodePatchConfig, error)
	CreateMaintenanceWindow(context.Context, storage.MaintenanceWindow) (*storage.MaintenanceWindow, error)
	GetMaintenanceWindow(context.Context, uuid.UUID) (*storage.MaintenanceWindow, error)
	ListMaintenanceWindows(context.Context, uuid.UUID) ([]storage.MaintenanceWindow, error)
	MarkMaintenanceWindowOpen(context.Context, uuid.UUID, *uuid.UUID) error
	MarkMaintenanceWindowClosing(context.Context, uuid.UUID) error
	MarkMaintenanceWindowClosed(context.Context, uuid.UUID) error
	MarkMaintenanceWindowAborted(context.Context, uuid.UUID) error
	ForceCloseMaintenanceWindow(context.Context, uuid.UUID) error
	CreateSquidProxy(context.Context, storage.SquidProxy) (*storage.SquidProxy, error)
	GetSquidProxy(context.Context, uuid.UUID) (*storage.SquidProxy, error)
	ListSquidProxies(context.Context, uuid.UUID) ([]storage.SquidProxy, error)
	UpdateSquidProxyStatus(context.Context, uuid.UUID, string, string) error
	UpdateSquidProxyWhitelist(context.Context, uuid.UUID, []string) error
	// Compliance reviews.
	ListComplianceReviews(context.Context, uuid.UUID, int, int) ([]storage.ComplianceReview, int, error)
	CreateComplianceReview(context.Context, *storage.ComplianceReview) (*storage.ComplianceReview, error)
	GetComplianceReview(context.Context, uuid.UUID) (*storage.ComplianceReview, error)
	CompleteComplianceReview(context.Context, uuid.UUID, uuid.UUID, *string) error
	DeleteComplianceReview(context.Context, uuid.UUID) error
	// Trust Center (public compliance portal).
	CreateSubprocessor(context.Context, *storage.Subprocessor) error
	ListSubprocessors(context.Context, string) ([]storage.Subprocessor, error)
	DeleteSubprocessor(context.Context, string) error
	CreateCertification(context.Context, *storage.Certification) error
	ListCertifications(context.Context, string) ([]storage.Certification, error)
	DeleteCertification(context.Context, string) error
	CreateFAQItem(context.Context, *storage.SecurityFAQItem) error
	ListFAQItems(context.Context, string) ([]storage.SecurityFAQItem, error)
	DeleteFAQItem(context.Context, string) error
	CreateIncidentReport(context.Context, *storage.IncidentReport) error
	ListIncidentReports(context.Context, string, int) ([]storage.IncidentReport, error)
	DeleteIncidentReport(context.Context, string) error
	GetTrustCenterData(context.Context, string) (*storage.TrustCenterData, error)
	GetTenantByName(context.Context, string) (*storage.Tenant, error)
	// Misconduct & whistleblowing (UC7).
	CreateMisconductCase(context.Context, storage.CreateMisconductCaseParams) (*storage.MisconductCase, error)
	GetMisconductCase(context.Context, uuid.UUID) (*storage.MisconductCase, error)
	ListMisconductCases(context.Context, storage.MisconductCaseFilter, int, int) ([]storage.MisconductCase, int, error)
	UpdateMisconductCase(context.Context, uuid.UUID, storage.UpdateMisconductCaseParams) (*storage.MisconductCase, error)
	SetMisconductCaseRiskScore(context.Context, uuid.UUID, int) error
	CreateWhistleblowerSubmission(context.Context, storage.CreateWhistleblowerSubmissionParams) (*storage.WhistleblowerSubmission, error)
	GetWhistleblowerSubmission(context.Context, uuid.UUID) (*storage.WhistleblowerSubmission, error)
	ListAllWhistleblowerSubmissions(context.Context) ([]storage.WhistleblowerSubmission, error)
	SweepWhistleblowerSubmissions(context.Context, time.Time) (int64, error)
	AttachCaseEvidence(context.Context, uuid.UUID, uuid.UUID) (*storage.CaseEvidenceLink, error)
	ListCaseEvidence(context.Context, uuid.UUID) ([]storage.CaseEvidenceLink, error)
	CreateRiskSignal(context.Context, storage.CreateRiskSignalParams) (*storage.RiskSignal, error)
	ListRiskSignals(context.Context, uuid.UUID) ([]storage.RiskSignal, error)
	DeleteRiskSignalsForCase(context.Context, uuid.UUID) error
	CountAuditLogsForActor(context.Context, uuid.UUID, time.Time) (int, error)
	CountSecurityEventsBySeverity(context.Context, uuid.UUID, time.Time) (map[string]int, error)
	CountFailedComplianceForTenant(context.Context, uuid.UUID, time.Time) (int, error)
	// Finacle integration (UC6): per-tenant connections, shift configs, and
	// branched profiles. ListFinacleProfilesByShift drives the rotate worker.
	CreateFinacleConnection(context.Context, storage.CreateFinacleConnectionParams) (*storage.FinacleConnection, error)
	GetFinacleConnection(context.Context, uuid.UUID) (*storage.FinacleConnection, error)
	ListFinacleConnections(context.Context, uuid.UUID) ([]storage.FinacleConnection, error)
	UpdateFinacleConnection(context.Context, uuid.UUID, storage.UpdateFinacleConnectionParams) (*storage.FinacleConnection, error)
	DeleteFinacleConnection(context.Context, uuid.UUID) error
	CreateFinacleShiftConfig(context.Context, storage.CreateFinacleShiftConfigParams) (*storage.FinacleShiftConfig, error)
	GetFinacleShiftConfig(context.Context, uuid.UUID) (*storage.FinacleShiftConfig, error)
	ListFinacleShiftConfigs(context.Context, uuid.UUID) ([]storage.FinacleShiftConfig, error)
	UpdateFinacleShiftConfig(context.Context, uuid.UUID, storage.UpdateFinacleShiftConfigParams) (*storage.FinacleShiftConfig, error)
	DeleteFinacleShiftConfig(context.Context, uuid.UUID) error
	UpsertFinacleProfile(context.Context, storage.UpsertFinacleProfileParams) (*storage.FinacleProfile, error)
	UpdateFinacleProfile(context.Context, uuid.UUID, storage.UpdateFinacleProfileParams) (*storage.FinacleProfile, error)
	GetFinacleProfile(context.Context, uuid.UUID) (*storage.FinacleProfile, error)
	ListFinacleProfiles(context.Context, uuid.UUID, int, int) ([]storage.FinacleProfile, int, error)
	ListFinacleProfilesByShift(context.Context, uuid.UUID) ([]storage.FinacleProfile, error)
	MarkFinacleProfileRotated(context.Context, uuid.UUID, string) error
	DeleteFinacleProfile(context.Context, uuid.UUID) error
	// Connectivity tests (pending action lifecycle).
	CreateNodeConnectivityTest(context.Context, storage.NodeConnectivityTest) (*storage.NodeConnectivityTest, error)
	ListPendingNodeConnectivityTests(context.Context, uuid.UUID) ([]storage.NodeConnectivityTest, error)
	MarkNodeConnectivityTestRunning(context.Context, uuid.UUID) error
	MarkNodeConnectivityTestCompleted(context.Context, uuid.UUID, bool, string) error
	MarkNodeConnectivityTestFailed(context.Context, uuid.UUID, string) error
	MarkNodeConnectivityTestByJobCompleted(context.Context, uuid.UUID, bool, string) error
}

func (s *Server) handleWorkerStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if _, ok := s.authorize(w, r, roleViewer); !ok {
		return
	}
	if s.worker == nil {
		http.Error(w, "worker unavailable", http.StatusServiceUnavailable)
		return
	}
	provider, ok := s.worker.(workerStatusProvider)
	if !ok {
		http.Error(w, "worker status unavailable", http.StatusServiceUnavailable)
		return
	}
	status := workerStatusResponseFrom(provider.Status(), s.jobIntegrationStatuses())
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(status); err != nil {
		s.logger.Warn("encode worker status", zap.Error(err))
	}
}

type workerStatusResponse struct {
	Backend         string                          `json:"backend"`
	Started         bool                            `json:"started"`
	QueueDepth      int                             `json:"queue_depth"`
	Active          int                             `json:"active"`
	LastError       string                          `json:"last_error,omitempty"`
	JobIntegrations map[string]jobIntegrationStatus `json:"job_integrations,omitempty"`
}

type jobIntegrationStatus struct {
	Mode                  string `json:"mode"`
	Label                 string `json:"label"`
	Detail                string `json:"detail,omitempty"`
	External              bool   `json:"external"`
	Simulated             bool   `json:"simulated"`
	MutatesInfrastructure bool   `json:"mutates_infrastructure"`
}

func workerStatusResponseFrom(status worker.Status, integrations map[string]jobIntegrationStatus) workerStatusResponse {
	return workerStatusResponse{
		Backend:         status.Backend,
		Started:         status.Started,
		QueueDepth:      status.QueueDepth,
		Active:          status.Active,
		LastError:       status.LastError,
		JobIntegrations: integrations,
	}
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, allowedRoles ...string) (*auth.Principal, bool) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return nil, false
	}

	if len(allowedRoles) == 0 {
		return principal, true
	}

	for _, role := range principal.Roles {
		for _, allowed := range allowedRoles {
			role = strings.TrimSpace(role)
			allowed = strings.TrimSpace(allowed)
			if strings.EqualFold(role, allowed) ||
				(strings.EqualFold(allowed, roleViewer) && isReadCapableRole(role)) {
				return principal, true
			}
		}
	}

	for _, role := range principal.Roles {
		if strings.EqualFold(strings.TrimSpace(role), roleAdmin) {
			return principal, true
		}
	}

	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
	return nil, false
}

// authorizePermission checks the effective permission set for local users.
// Static principals used by integrations and legacy tests retain the role
// fallback until they are backed by a persisted local user.
func (s *Server) authorizePermission(w http.ResponseWriter, r *http.Request, permission string, fallbackRoles ...string) (*auth.Principal, bool) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return nil, false
	}
	for _, role := range principal.Roles {
		if strings.EqualFold(strings.TrimSpace(role), roleAdmin) {
			return principal, true
		}
	}

	if principal.Type == "user" {
		userID := principalStorageUserID(s, r.Context(), principal)
		if userID != uuid.Nil {
			permissions, err := s.store.GetUserPermissions(r.Context(), userID)
			if err != nil {
				s.logger.Error("get effective user permissions", zap.Error(err), zap.String("permission", permission))
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return nil, false
			}
			// Stores used by legacy/static test configurations may not expose
			// persisted permission data. Preserve their role-based behavior;
			// the real store returns an allocated (possibly empty) slice.
			if permissions == nil {
				return s.authorize(w, r, fallbackRoles...)
			}
			for _, granted := range permissions {
				if strings.EqualFold(strings.TrimSpace(granted), strings.TrimSpace(permission)) {
					return principal, true
				}
			}
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return nil, false
		}
	}

	return s.authorize(w, r, fallbackRoles...)
}

func isReadCapableRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case roleViewer, roleOperator, roleInvestigator, roleCISO:
		return true
	default:
		return false
	}
}

type registerNodeRequest struct {
	TenantID       uuid.UUID `json:"tenant_id"`
	TenantName     string    `json:"tenant_name"`
	Hostname       string    `json:"hostname"`
	OS             *string   `json:"os"`
	Arch           *string   `json:"arch"`
	PublicIP       *string   `json:"public_ip"`
	BootstrapToken string    `json:"bootstrap_token"`
}

func (r registerNodeRequest) validate() error {
	if strings.TrimSpace(r.Hostname) == "" {
		return fmt.Errorf("hostname is required")
	}
	if strings.TrimSpace(r.BootstrapToken) == "" {
		return fmt.Errorf("bootstrap_token is required")
	}
	if r.TenantID == uuid.Nil && strings.TrimSpace(r.TenantName) == "" {
		return fmt.Errorf("tenant_name is required when tenant_id is not provided")
	}
	return nil
}

type registerNodeResponse struct {
	NodeID            string           `json:"node_id"`
	TenantID          string           `json:"tenant_id"`
	Intervals         map[string]int64 `json:"intervals"`
	ProvisioningHints string           `json:"provisioning_hints"`
}

func defaultNodeIntervals() map[string]int64 {
	return map[string]int64{
		"heartbeat":   60,
		"scan":        300,
		"provision":   3600,
		"policy_sync": 600,
	}
}

func (s *Server) handleNodeRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	var req registerNodeRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	tenantID := req.TenantID
	if tenantID == uuid.Nil {
		if s.cfg.Registration.DefaultTenantID != "" {
			parsed, err := uuid.Parse(s.cfg.Registration.DefaultTenantID)
			if err != nil {
				http.Error(w, "invalid default tenant id", http.StatusInternalServerError)
				return
			}
			tenantID = parsed
		}
	}

	if tenantID == uuid.Nil {
		if strings.TrimSpace(req.TenantName) == "" {
			http.Error(w, "tenant_id or tenant_name required", http.StatusBadRequest)
			return
		}
		tenantID = uuid.New()
	}

	var bootstrapAllowed bool
	if len(s.cfg.Registration.BootstrapTokens) == 0 {
		bootstrapAllowed = true
	} else {
		token := strings.TrimSpace(req.BootstrapToken)
		for _, t := range s.cfg.Registration.BootstrapTokens {
			if token == strings.TrimSpace(t) {
				bootstrapAllowed = true
				break
			}
		}
	}
	if !bootstrapAllowed {
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}

	if s.store == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}

	tenant, err := s.store.EnsureTenant(r.Context(), tenantID, req.TenantName)
	if err != nil {
		s.logger.Error("ensure tenant", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	hostname := strings.TrimSpace(req.Hostname)
	if existing, err := s.store.GetNodeByHostname(r.Context(), tenant.ID, hostname); err != nil {
		s.logger.Error("lookup existing node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	} else if existing != nil {
		s.logger.Info("node already registered",
			zap.String("tenant_id", tenant.ID.String()),
			zap.String("node_id", existing.ID.String()),
			zap.String("hostname", hostname),
		)
		respondRegistration(w, s.logger, registerNodeResponse{
			NodeID:            existing.ID.String(),
			TenantID:          tenant.ID.String(),
			Intervals:         defaultNodeIntervals(),
			ProvisioningHints: tenant.Name,
		})
		return
	}

	node := &storage.Node{
		ID:       uuid.New(),
		TenantID: tenant.ID,
		Hostname: hostname,
		OS:       toNullString(req.OS),
		Arch:     toNullString(req.Arch),
		PublicIP: toNullString(req.PublicIP),
	}

	created, err := s.store.CreateNode(r.Context(), node)
	if err != nil {
		s.logger.Error("register node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	respondRegistration(w, s.logger, registerNodeResponse{
		NodeID:            created.ID.String(),
		TenantID:          tenant.ID.String(),
		Intervals:         defaultNodeIntervals(),
		ProvisioningHints: tenant.Name,
	})
}

func respondRegistration(w http.ResponseWriter, logger *zap.Logger, resp registerNodeResponse) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil && logger != nil {
		logger.Warn("encode registration response", zap.Error(err))
	}
}

const (
	defaultListLimit = 100
	maxListLimit     = 500

	roleViewer   = "viewer"
	roleOperator = "operator"
	roleAdmin    = "admin"
	roleCISO     = "ciso"

	requestIDHeader = "X-Request-Id"
)

type contextKey string

const (
	contextKeyRequestID contextKey = "controlone.request_id"
)

func parseLimitOffset(values map[string][]string) (int, int, error) {
	limit := defaultListLimit
	if v := firstQueryValue(values, "limit"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed <= 0 {
			return 0, 0, fmt.Errorf("invalid limit")
		}
		if parsed > maxListLimit {
			parsed = maxListLimit
		}
		limit = parsed
	}

	offset := 0
	if v := firstQueryValue(values, "offset"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 0 {
			return 0, 0, fmt.Errorf("invalid offset")
		}
		offset = parsed
	}

	return limit, offset, nil
}

func firstQueryValue(values map[string][]string, key string) string {
	if values == nil {
		return ""
	}
	if vals, ok := values[key]; ok && len(vals) > 0 {
		return vals[0]
	}
	return ""
}

// TaskQueue defines minimal worker manager contract for enqueuing asynchronous tasks.
type TaskQueue interface {
	Enqueue(worker.Task) error
	// EnqueueAt schedules a task to run no earlier than the given time. A zero
	// time must behave exactly like Enqueue.
	EnqueueAt(worker.Task, time.Time) error
}

type workerStatusProvider interface {
	Status() worker.Status
}

type durableJobRegistrar interface {
	RegisterDurableJobHandler(string, worker.DurableJobHandler)
}

// Server wraps the HTTP server lifecycle for the control plane API.
type Server struct {
	vulnerabilityContentMu  sync.RWMutex
	logger                  *zap.Logger
	cfg                     *config.Config
	http                    *http.Server
	store                   Store
	worker                  TaskQueue
	authMW                  *auth.Middleware
	baseRouter              *http.ServeMux
	jobHandlers             map[string]jobHandler
	provisioningEngine      *provisioning.Engine
	complianceEngine        *compliance.Engine
	complianceScheduler     *ComplianceScheduler
	retentionScheduler      *RetentionScheduler
	eventIngestReplay       *EventIngestReplayScheduler
	ipBlockExpiryScheduler  *IPBlockExpiryScheduler
	reviewReminderScheduler *ReviewReminderScheduler
	healthScheduler         *HealthScheduler
	siemForwardingScheduler *SIEMForwardingScheduler
	privateAccessScheduler  *PrivateAccessImportScheduler
	agentSigningOnce        sync.Once
	agentSigning            *agentSigningMaterial
	policySigningOnce       sync.Once
	policySigning           *agentSigningMaterial

	// policyKeyOnce + policyKeyPEM cache the policy public key shipped to
	// agents in the enrollment response. Loaded at most once per process —
	// missing-file warnings surface on the first enrollment that needed it.
	// See enrollment.go's policyPublicKeyPEM().
	policyKeyOnce sync.Once
	policyKeyPEM  []byte

	// enrollmentReaper drives the background loop that flips nodes stuck in
	// enrollment_pending to enrollment_failed after enrollmentPendingTimeout.
	enrollmentReaper enrollmentReaperState
	// clockOverride is optional — tests override it to deterministically
	// drive the reaper without real wall-clock delays.
	clockOverride   func() time.Time
	patchReviewStop func()
	// auditAsync controls whether recordAudit dispatches the store write on a
	// goroutine. Production defaults to true; tests flip it to false per-server
	// to keep audit writes deterministic without touching a shared global.
	auditAsync bool
	// sealer encrypts provider credentials at rest. nil means secrets
	// encryption is not configured — mutating endpoints must refuse to write.
	sealer           *secretbox.Sealer
	networkProbe     func(context.Context, string, int, string, networkdevice.Credential) networkdevice.Result
	networkInventory func(context.Context, string, int, string, networkdevice.Credential) networkdevice.Inventory
	// smtpSend is replaceable in tests. Production uses sendSMTPMessage.
	smtpSend func(context.Context, storage.SMTPSettings, string, []string) error
	// Alert email hooks keep delivery deterministic in tests. Production sends
	// asynchronously through sendSMTPContent.
	smtpAlertSend      func(context.Context, storage.SMTPSettings, string, []string, string) error
	alertEmailDispatch func(func())
	// eventBus delivers realtime events (policy.updated, alert.opened, ...)
	// to SSE subscribers and internal correlators. nil means events are a no-op.
	eventBus *eventbus.Bus
	// webhookBridge subscribes to the event bus and dispatches webhooks
	// for events that have matching webhook subscribers.
	webhookBridge   *WebhookBridge
	correlationCtx  context.Context
	correlationStop context.CancelFunc
	correlationEng  *correlation.Engine
	// webauthn handles registration + assertion verification. nil means
	// webauthn is disabled and the relevant endpoints return 503.
	webauthn *webauthnlib.WebAuthn
	// Doris analytic store. Both nil when not configured.
	dorisClient *doris.Client
	dorisWriter *doris.Writer
	// Local small-fleet analytic read store. Nil when disabled or not yet
	// configured.
	localAnalytics *smallanalytics.Store
	// Per-(tenant, node) token-bucket rate limiter for /events/ingest. Lazily
	// initialised on first request.
	ingestLimiter *rateLimiterRegistry
	// Rolling current windows used by anomaly.ip_behavior scoring.
	ipBehaviorWindowsOnce sync.Once
	ipBehaviorWindows     ipBehaviorCurrentWindowStore
	// LDAP authenticator — nil when LDAP is disabled in config. Login flow
	// falls through to it after local password verify fails.
	ldapProvider interface {
		Authenticate(context.Context, string, string) (*auth.LDAPUser, error)
	}
	// ipIntel handles geo + ASN + reputation lookups for Investigate.
	// nil when no provider is configured; handler degrades gracefully.
	ipIntel *ipintel.Service
	// threatIntel keeps built-in and operator-configured bad-IP feeds hot so
	// Investigate, web-log enrichment, and auto-blocking share one verdict.
	threatIntel     *threatintel.Manager
	threatIntelStop context.CancelFunc
	// offlineContent exposes signed airgapped content bundles to enrichment,
	// detectors, and operator status views.
	offlineContentRoot         string
	contentPackDetectionsMu    sync.Mutex
	contentPackDetectionsCache map[uuid.UUID]contentPackDetectionCacheEntry
	contentPackTemporalMu      sync.Mutex
	contentPackTemporalEval    *detections.StatefulEvaluator
	// connectRegistry powers the operator "onboard a server" wizard. Lazy
	// because most servers never invoke it; tests inject a stub via
	// connectRegistryOverride to skip real network calls.
	connectRegistryOnce     sync.Once
	connectRegistryInst     *connect.Registry
	connectRegistryOverride *connect.Registry

	// Misconduct & whistleblowing (UC7) — process-local rate limiter +
	// PoW challenge store. Lazily initialised on first /intake call.
	misconductOnce   sync.Once
	whistleblowerLim *whistleblowerLimiter

	// finacleClient drives the outbound Finacle connector for sync + shift
	// rotation. Tests inject a fake; production wires a real client at boot.
	// nil ⇒ stubFinacleClient, which always returns errFinacleUnconfigured
	// (handlers convert that into 503-style messages).
	finacleClient finacleClient
	// amlClient proxies AML/KYC screening to CloudSpaceLab/aml-service.
	// nil means aml.base_url is not configured or failed validation.
	amlClient amlScreener
	// aiClientFactory lets tests inject deterministic tool-use transcripts.
	// Production builds the provider client from the tenant AI config.
	aiClientFactory func(storage.AIConfig) (llm.Client, error)
	aiClock         func() time.Time

	// metricAlertCooldowns tracks the last alert time per rule+node to prevent
	// alert storms. Keyed by "ruleID:nodeID".
	metricAlertCooldowns   map[string]time.Time
	metricAlertCooldownsMu sync.Mutex

	logDumpMaintenanceCancel context.CancelFunc
	logDumpMaintenanceWG     sync.WaitGroup
}

// deepHealthy reports whether all critical sub-systems are reachable. Used
// by /healthz/deep so load balancers can route around degraded replicas
// without taking healthy ones down on a transient blip.
func (s *Server) deepHealthy(ctx context.Context) bool {
	if s == nil {
		return false
	}
	if s.store == nil {
		return false
	}
	if s.dorisClient != nil {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := s.dorisClient.Ping(ctx); err != nil {
			return false
		}
	}
	if s.dorisWriter != nil && !s.dorisWriter.Healthy() {
		return false
	}
	if s.localAnalytics != nil {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := s.localAnalytics.Healthy(ctx); err != nil {
			return false
		}
	}
	return true
}

func (s *Server) startCorrelationEngine() {
	if s == nil || s.eventBus == nil || s.store == nil {
		return
	}
	if s.correlationEng != nil {
		return
	}
	s.correlationEng = correlation.New(correlationStoreAdapter{s}, s.eventBus, s.logger)
	s.correlationEng.SetNotificationDispatcher(s)
	s.correlationCtx, s.correlationStop = context.WithCancel(context.Background())
	go s.correlationEng.Run(s.correlationCtx)
}

// startBehavioralRollup launches the periodic behavioral baseline computation
// in a goroutine. Safe to call multiple times; subsequent calls are no-ops.
func (s *Server) startBehavioralRollup() {
	if s == nil || s.store == nil {
		return
	}
	interval := time.Hour
	rollup := behavioral.NewRollup(behavioralStoreAdapter{s.store}, s.logger, interval, 30)
	ctx, cancel := context.WithCancel(context.Background())
	go rollup.Run(ctx)
	_ = cancel
}

// behavioralStoreAdapter narrows Store to the behavioral package's needs.
type behavioralStoreAdapter struct {
	store Store
}

func (a behavioralStoreAdapter) AggregatePortObservations(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]storage.PortObservationStats, error) {
	return a.store.AggregatePortObservations(ctx, tenantID, since)
}
func (a behavioralStoreAdapter) AggregateIPBehaviorBaselineStats(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]storage.IPBehaviorBaselineStats, error) {
	store, ok := a.store.(interface {
		AggregateIPBehaviorBaselineStats(context.Context, uuid.UUID, time.Time) ([]storage.IPBehaviorBaselineStats, error)
	})
	if !ok {
		return nil, nil
	}
	return store.AggregateIPBehaviorBaselineStats(ctx, tenantID, since)
}
func (a behavioralStoreAdapter) UpsertBehavioralBaseline(ctx context.Context, tenantID uuid.UUID, nodeID *uuid.UUID, signalType, dimension string, baseline map[string]any, windowDays int) error {
	return a.store.UpsertBehavioralBaseline(ctx, tenantID, nodeID, signalType, dimension, baseline, windowDays)
}
func (a behavioralStoreAdapter) ListTenants(ctx context.Context, namePrefix string, limit, offset int) ([]storage.Tenant, int, error) {
	return a.store.ListTenants(ctx, namePrefix, limit, offset)
}

// correlationStoreAdapter narrows Store to the CorrelationEngine's needs.
type correlationStoreAdapter struct {
	server *Server
}

func (a correlationStoreAdapter) ListCorrelationRules(ctx context.Context, tenantID uuid.UUID) ([]storage.CorrelationRule, error) {
	return a.server.store.ListCorrelationRules(ctx, tenantID)
}
func (a correlationStoreAdapter) CreateAlert(ctx context.Context, p storage.CreateAlertParams) (*storage.Alert, error) {
	return a.server.createAlert(ctx, p)
}
func (a correlationStoreAdapter) UpdateOpenAlertOccurrence(ctx context.Context, p storage.CreateAlertParams) (*storage.Alert, error) {
	alert, err := a.server.store.UpdateOpenAlertOccurrence(ctx, p)
	if errors.Is(err, storage.ErrAlertRenotificationDue) {
		a.server.dispatchAlertEmail(*alert)
		return alert, nil
	}
	if errors.Is(err, storage.ErrAlertDeduped) {
		a.server.recordAudit(ctx, a.server.systemActor(), alert.TenantID, "alert.occurrence_suppressed", "alert", alert.ID.String(), alertDeliveryAuditMetadata(*alert, nil))
		return alert, nil
	}
	return alert, err
}
func (a correlationStoreAdapter) HandleCorrelationResponse(ctx context.Context, rule storage.CorrelationRule, alert *storage.Alert, ev eventbus.Event) error {
	return a.server.handleCorrelationResponse(ctx, rule, alert, ev)
}

// publishEvent fan-outs a realtime event to SSE subscribers. Safe to call
// when the bus is not configured (no-op).
func (s *Server) publishEvent(ev eventbus.Event) {
	if s == nil || s.eventBus == nil {
		return
	}
	s.eventBus.Publish(ev)
}

// Handler exposes the HTTP handler for testing.
func (s *Server) Handler() http.Handler {
	return s.http.Handler
}

func (s *Server) registerRoutes() {
	s.baseRouter.HandleFunc("/api/v1/ping", s.handlePing)
	// Local + LDAP login (Phase 9). /login + /logout do NOT require an
	// existing session; the auth middleware whitelists them.
	s.baseRouter.HandleFunc("/api/v1/auth/login", s.handleAuthLogin)
	s.baseRouter.HandleFunc("/api/v1/auth/logout", s.handleAuthLogout)
	s.baseRouter.HandleFunc("/api/v1/auth/me", s.handleAuthMe)
	// RBAC + permissions catalog.
	s.baseRouter.HandleFunc("/api/v1/permissions", s.handlePermissions)
	s.baseRouter.HandleFunc("/api/v1/roles/permissions", s.handleRolesWithPermissions)
	s.baseRouter.HandleFunc("/api/v1/roles/", s.handleRoleSubroutes)
	// Custom dashboards builder (Phase 10).
	s.baseRouter.HandleFunc("/api/v1/dashboards", s.handleDashboardsCollection)
	s.baseRouter.HandleFunc("/api/v1/dashboards/", s.handleDashboardSubroutes)
	s.baseRouter.HandleFunc("/api/v1/nodes", s.handleNodesCollection)
	s.baseRouter.HandleFunc("/api/v1/nodes/", s.handleNodeResource)
	s.baseRouter.HandleFunc("/api/v1/targets", s.handleTargetsCollection)
	s.baseRouter.HandleFunc("/api/v1/targets/", s.handleTargetResource)
	s.baseRouter.HandleFunc("/api/v1/network-onboarding/policy", s.handleNetworkOnboardingPolicy)
	s.baseRouter.HandleFunc("/api/v1/network-onboarding/", s.handleNetworkOnboarding)
	s.baseRouter.HandleFunc("/api/v1/network-inventory/", s.handleNetworkInventory)
	s.baseRouter.HandleFunc("/api/v1/network-configuration/", s.handleNetworkConfiguration)
	s.baseRouter.HandleFunc("/api/v1/network-telemetry/", s.handleNetworkTelemetry)
	s.baseRouter.HandleFunc("/api/v1/knowledge-graph/", s.handleKnowledgeGraph)
	s.baseRouter.HandleFunc("/api/v1/node-services", s.handleTenantNodeServices)
	s.baseRouter.HandleFunc("/api/v1/ai/config", s.handleAIConfig)
	s.baseRouter.HandleFunc("/api/v1/ai/test", s.handleAITest)
	s.baseRouter.HandleFunc("/api/v1/ai/ask", s.handleAIAsk)
	s.baseRouter.HandleFunc("/api/v1/ai/investigations", s.handleAIInvestigations)
	s.baseRouter.HandleFunc("/api/v1/ai/operator/proposals", s.handleAIOperatorProposals)
	s.baseRouter.HandleFunc("/api/v1/ai/logfixer/runs", s.handleAILogFixerRuns)
	s.baseRouter.HandleFunc("/api/v1/tenants", s.handleTenantsCollection)
	s.baseRouter.HandleFunc("/api/v1/tenants/", s.handleTenantResource)
	s.baseRouter.HandleFunc("/api/v1/jobs", s.handleJobsCollection)
	s.baseRouter.HandleFunc("/api/v1/jobs/", s.handleJobSubroutes)
	s.baseRouter.HandleFunc("/api/v1/templates", s.handleTemplatesCollection)
	s.baseRouter.HandleFunc("/api/v1/templates/", s.handleTemplateSubroutes)
	s.baseRouter.HandleFunc("/api/v1/users", s.handleUsersCollection)
	s.baseRouter.HandleFunc("/api/v1/users/", s.handleUserSubroutes)
	s.baseRouter.HandleFunc("/api/v1/roles", s.handleRolesCollection)
	s.baseRouter.HandleFunc("/api/v1/compliance/evaluate", s.handleComplianceEvaluate)
	s.baseRouter.HandleFunc("/api/v1/me", s.handleProfile)
	s.baseRouter.HandleFunc("/api/v1/register", s.handleNodeRegistration)
	s.baseRouter.HandleFunc("/api/v1/audit", s.handleAuditCollection)
	s.baseRouter.HandleFunc("/api/v1/worker/status", s.handleWorkerStatus)
	s.baseRouter.HandleFunc("/api/v1/policies", s.handlePoliciesCollection)
	s.baseRouter.HandleFunc("/api/v1/policies/", s.handlePolicySubroutes)
	s.baseRouter.HandleFunc("/api/v1/compliance/nodes/", s.handleComplianceNodeHistory)
	s.baseRouter.HandleFunc("/api/v1/compliance/report", s.handleAgentComplianceReport)
	s.baseRouter.HandleFunc("/api/v1/compliance/results", s.handleComplianceResults)
	s.baseRouter.HandleFunc("/api/v1/compliance/summary", s.handleComplianceSummary)
	s.baseRouter.HandleFunc("/api/v1/compliance/export", s.handleComplianceExport)
	s.baseRouter.HandleFunc("/api/v1/telemetry", s.handleTelemetryIngest)
	s.baseRouter.HandleFunc("/api/v1/logs", s.handleLogIngest)
	s.baseRouter.HandleFunc("/api/v1/heartbeat", s.handleAgentLivenessHeartbeat)
	s.baseRouter.HandleFunc("/api/v1/mesh/peers", s.handleMeshPeers)
	s.baseRouter.HandleFunc("/api/v1/mesh/rotate", s.handleMeshRotate)
	s.baseRouter.HandleFunc("/api/v1/telemetry/metrics", s.handleTelemetryMetrics)
	s.baseRouter.HandleFunc("/api/v1/telemetry/logs", s.handleTelemetryLogs)
	s.baseRouter.HandleFunc("/api/v1/log-dumps", s.handleLogDumps)
	s.baseRouter.HandleFunc("/api/v1/log-dumps/", s.handleLogDumpResource)
	s.baseRouter.HandleFunc("/api/v1/agent/log-dumps/", s.handleAgentLogDumpResource)
	s.baseRouter.HandleFunc("/api/v1/telemetry/nodes/", s.handleTelemetryNodeSubroutes)
	s.baseRouter.HandleFunc("/api/v1/compliance/trends", s.handleComplianceTrends)
	s.baseRouter.HandleFunc("/api/v1/compliance/control-posture", s.handleComplianceControlPosture)
	s.baseRouter.HandleFunc("/api/v1/remediation/matrix", s.handleRemediationMatrix)
	s.baseRouter.HandleFunc("/api/v1/remediation/scripts", s.handleRemediationScriptsCollection)
	s.baseRouter.HandleFunc("/api/v1/remediation/scripts/", s.handleRemediationScriptSubroutes)
	s.baseRouter.HandleFunc("/api/v1/remediation/approvals", s.handleRemediationApprovalsCollection)
	s.baseRouter.HandleFunc("/api/v1/remediation/approvals/", s.handleRemediationApprovalSubroutes)
	s.baseRouter.HandleFunc("/api/v1/remediation/circuit-breaker/", s.handleRemediationCircuitBreakerSubroutes)
	s.baseRouter.HandleFunc("/api/v1/action-plans", s.handleActionPlansCollection)
	s.baseRouter.HandleFunc("/api/v1/action-plans/", s.handleActionPlanSubroutes)
	s.baseRouter.HandleFunc("/api/v1/telemetry/retention/policies", s.handleRetentionPoliciesCollection)
	s.baseRouter.HandleFunc("/api/v1/telemetry/retention/cleanup", s.handleRetentionCleanup)
	s.baseRouter.HandleFunc("/api/v1/secrets/groups", s.handleSecretGroupsCollection)
	s.baseRouter.HandleFunc("/api/v1/secrets/groups/", s.handleSecretGroupSubroutes)
	s.baseRouter.HandleFunc("/api/v1/secrets/sync", s.handleSecretsSync)
	s.baseRouter.HandleFunc("/api/v1/access/entitlements", s.handleEntitlementsCollection)
	s.baseRouter.HandleFunc("/api/v1/access/entitlements/", s.handleEntitlementSubroutes)
	s.baseRouter.HandleFunc("/api/v1/access/sync", s.handleAccessSync)
	s.baseRouter.HandleFunc("/api/v1/webhooks", s.handleWebhooksCollection)
	s.baseRouter.HandleFunc("/api/v1/settings/smtp", s.handleSMTPSettings)
	s.baseRouter.HandleFunc("/api/v1/settings/smtp/test", s.handleTestSMTPSettings)
	s.baseRouter.HandleFunc("/api/v1/sessions", s.handleSessionsCollection)
	s.baseRouter.HandleFunc("/api/v1/sessions/", s.handleSessionSubroutes)
	s.baseRouter.HandleFunc("/api/v1/webhooks/", s.handleWebhookSubroutes)
	s.baseRouter.HandleFunc("/api/v1/enrollment-tokens", s.handleEnrollmentTokensCollection)
	s.baseRouter.HandleFunc("/api/v1/enrollment-tokens/", s.handleEnrollmentTokenSubroutes)
	s.baseRouter.HandleFunc("/api/v1/enroll", s.handleEnroll)
	s.baseRouter.HandleFunc("/api/v1/agent/install-script", s.handleAgentInstallScript)
	s.baseRouter.HandleFunc("/api/v1/agent/binary", s.handleAgentBinary)
	s.baseRouter.HandleFunc("/api/v1/agent/binary/manifest", s.handleAgentBinaryManifest)
	s.baseRouter.HandleFunc("/api/v1/agent/public-key", s.handleAgentPublicKey)
	s.baseRouter.HandleFunc("/api/v1/agent/rules", s.handleAgentRules)
	s.baseRouter.HandleFunc("/api/v1/agent-rollout", s.handleAgentRollout)
	s.baseRouter.HandleFunc("/api/v1/agent/bundle", s.handleAgentBundle)
	s.baseRouter.HandleFunc("/api/v1/fleet/enroll", s.handleFleetEnroll)
	s.baseRouter.HandleFunc("/api/v1/fleet/enroll/", s.handleFleetEnrollStatus)
	s.baseRouter.HandleFunc("/api/v1/compliance/scan", s.handleComplianceBatchScan)
	s.baseRouter.HandleFunc("/api/v1/rollout/waves", s.handleRolloutWavesCollection)
	s.baseRouter.HandleFunc("/api/v1/rollout/waves/", s.handleRolloutWaveSubroutes)
	s.baseRouter.HandleFunc("/api/v1/clusters", s.handleClusters)
	s.baseRouter.HandleFunc("/api/v1/clusters/", s.handleClusterSubroutes)
	s.baseRouter.HandleFunc("/api/v1/provider-credentials", s.handleProviderCredentialsCollection)
	s.baseRouter.HandleFunc("/api/v1/provider-credentials/", s.handleProviderCredentialSubroutes)
	s.baseRouter.HandleFunc("/api/v1/hypervisor-hosts", s.handleHypervisorHostsCollection)
	s.baseRouter.HandleFunc("/api/v1/hypervisor-hosts/", s.handleHypervisorHostSubroutes)
	s.baseRouter.HandleFunc("/api/v1/events/stream", s.handleEventsStream)
	s.baseRouter.HandleFunc("/api/v1/rules/port", s.handlePortRulesCollection)
	s.baseRouter.HandleFunc("/api/v1/rules/port/", s.handlePortRuleSubroutes)
	s.baseRouter.HandleFunc("/api/v1/rules/log", s.handleLogRulesCollection)
	s.baseRouter.HandleFunc("/api/v1/rules/log/", s.handleLogRuleSubroutes)
	s.baseRouter.HandleFunc("/api/v1/rules/metric", s.handleMetricThresholdRulesCollection)
	s.baseRouter.HandleFunc("/api/v1/rules/metric/", s.handleMetricThresholdRuleSubroutes)
	s.baseRouter.HandleFunc("/api/v1/security-events", s.handleSecurityEventsCollection)
	s.baseRouter.HandleFunc("/api/v1/health-incidents", s.handleHealthIncidentsCollection)
	// Predictive server downtime — Use Case 5 (PR 31).
	s.baseRouter.HandleFunc("/api/v1/health/at-risk", s.handleAtRiskFleet)
	s.baseRouter.HandleFunc("/api/v1/rule-triggers", s.handleRuleTriggersCollection)
	s.baseRouter.HandleFunc("/api/v1/dashboard/overview", s.handleDashboardOverview)
	s.baseRouter.HandleFunc("/api/v1/control-room/overview", s.handleControlRoomOverview)
	s.baseRouter.HandleFunc("/api/v1/control-room/executive-overview", s.handleControlRoomExecutiveOverview)
	s.baseRouter.HandleFunc("/api/v1/coverage/", s.handleCoverageSubroutes)
	s.baseRouter.HandleFunc("/api/v1/content-packs", s.handleContentPacksCollection)
	s.baseRouter.HandleFunc("/api/v1/content-packs/", s.handleContentPackSubroutes)
	s.baseRouter.HandleFunc("/api/v1/siem/forwarding-destinations", s.handleSIEMForwardingDestinations)
	s.baseRouter.HandleFunc("/api/v1/siem/imports", s.handleSIEMImports)
	s.baseRouter.HandleFunc("/api/v1/private-access/provider-accounts", s.handlePrivateAccessProviderAccounts)
	s.baseRouter.HandleFunc("/api/v1/private-access/provider-accounts/", s.handlePrivateAccessProviderAccountSubroutes)
	s.baseRouter.HandleFunc("/api/v1/private-access/import-runs", s.handlePrivateAccessImportRuns)
	s.baseRouter.HandleFunc("/api/v1/private-access/snapshots", s.handlePrivateAccessSnapshots)
	s.baseRouter.HandleFunc("/api/v1/private-access/exposure/findings", s.handlePrivateAccessExposureFindings)
	s.baseRouter.HandleFunc("/api/v1/private-access/exposure/findings/", s.handlePrivateAccessExposureFindingSubroutes)
	s.baseRouter.HandleFunc("/api/v1/private-access/exposure/reconcile", s.handlePrivateAccessExposureReconcile)
	s.baseRouter.HandleFunc("/api/v1/soc/cases", s.handleSOCCasesCollection)
	s.baseRouter.HandleFunc("/api/v1/soc/cases/", s.handleSOCCaseSubroutes)
	s.baseRouter.HandleFunc("/api/v1/team/metrics", s.handleTeamMetrics)
	s.baseRouter.HandleFunc("/api/v1/team/trends", s.handleTeamTrends)
	s.baseRouter.HandleFunc("/api/v1/team/activity", s.handleTeamActivityFeed)
	s.baseRouter.HandleFunc("/api/v1/team/gaps", s.handleTeamCoverageGaps)
	s.baseRouter.HandleFunc("/api/v1/team/users", s.handleTeamUsers)
	s.baseRouter.HandleFunc("/api/v1/notifications", s.serveNotifications)
	s.baseRouter.HandleFunc("/api/v1/notifications/", s.serveNotifications)
	s.baseRouter.HandleFunc("/api/v1/metrics/risk-score", s.handleMetricsRiskScore)
	s.baseRouter.HandleFunc("/api/v1/metrics/mttd", s.handleMetricsMTTD)
	s.baseRouter.HandleFunc("/api/v1/metrics/mttr", s.handleMetricsMTTR)
	s.baseRouter.HandleFunc("/api/v1/metrics/remediation-velocity", s.handleMetricsRemediationVelocity)
	s.baseRouter.HandleFunc("/api/v1/metrics/findings-aging", s.handleMetricsFindingsAging)
	// Per-role dashboard history + framework breakdown.
	s.baseRouter.HandleFunc("/api/v1/dashboard/metrics/risk-score/history", s.handleMetricsRiskScoreHistory)
	s.baseRouter.HandleFunc("/api/v1/dashboard/metrics/remediation-velocity/history", s.handleMetricsRemediationVelocityHistory)
	s.baseRouter.HandleFunc("/api/v1/dashboard/metrics/compliance/by-framework", s.handleMetricsComplianceByFramework)
	// Admin self-health, ingest, tenant activity, SLO and capacity dashboards.
	s.baseRouter.HandleFunc("/api/v1/admin/self-health", s.handleAdminSelfHealth)
	s.baseRouter.HandleFunc("/api/v1/admin/ingest/throughput", s.handleAdminIngestThroughput)
	s.baseRouter.HandleFunc("/api/v1/admin/ingest/backlog", s.handleAdminIngestBacklog)
	s.baseRouter.HandleFunc("/api/v1/admin/tenants/activity", s.handleAdminTenantsActivity)
	s.baseRouter.HandleFunc("/api/v1/admin/slo", s.handleAdminSLO)
	s.baseRouter.HandleFunc("/api/v1/admin/capacity", s.handleAdminCapacity)

	// Onboarding wizard (operator "add a server" flow)
	s.baseRouter.HandleFunc("/api/v1/onboarding/test-connection", s.handleOnboardingTestConnection)
	s.baseRouter.HandleFunc("/api/v1/onboarding/protocols", s.handleOnboardingProtocols)

	s.baseRouter.HandleFunc("/api/v1/alerts", s.handleAlertsCollection)
	s.baseRouter.HandleFunc("/api/v1/alerts/", s.handleAlertSubroutes)
	s.baseRouter.HandleFunc("/api/v1/access-requests", s.handleAccessRequestsCollection)
	s.baseRouter.HandleFunc("/api/v1/access-requests/", s.handleAccessRequestSubroutes)
	s.baseRouter.HandleFunc("/api/v1/ssh-ca", s.handleSSHCA)
	s.baseRouter.HandleFunc("/api/v1/ssh-ca/sign-cert", s.handleSSHCASignCert)
	s.baseRouter.HandleFunc("/api/v1/command-acl", s.handleCommandACLCollection)
	s.baseRouter.HandleFunc("/api/v1/command-acl/", s.handleCommandACLSubroutes)
	s.baseRouter.HandleFunc("/api/v1/command-acls", s.handleCommandACLCollection)
	s.baseRouter.HandleFunc("/api/v1/command-acls/", s.handleCommandACLSubroutes)
	s.baseRouter.HandleFunc("/api/v1/correlation-rules", s.handleCorrelationRulesCollection)
	s.baseRouter.HandleFunc("/api/v1/correlation-rules/", s.handleCorrelationRuleSubroutes)
	s.baseRouter.HandleFunc("/api/v1/compliance/recommendations", s.handleRecommendations)
	s.baseRouter.HandleFunc("/api/v1/compliance/simulate", s.handleSimulate)
	s.baseRouter.HandleFunc("/api/v1/reports", s.handleReportsCollection)
	s.baseRouter.HandleFunc("/api/v1/reports/", s.handleReportExport)
	s.baseRouter.HandleFunc("/api/v1/mfa/factors", s.handleMFAFactors)
	s.baseRouter.HandleFunc("/api/v1/mfa/factors/", s.handleMFAFactorSubroutes)
	s.baseRouter.HandleFunc("/api/v1/mfa/recovery-codes", s.handleMFARecoveryCodes)
	s.baseRouter.HandleFunc("/api/v1/mfa/totp/enroll/begin", s.handleTOTPEnrollBegin)
	s.baseRouter.HandleFunc("/api/v1/mfa/totp/enroll/finish", s.handleTOTPEnrollFinish)
	s.baseRouter.HandleFunc("/api/v1/mfa/step-up/begin", s.handleStepUpBegin)
	s.baseRouter.HandleFunc("/api/v1/mfa/step-up/verify", s.handleStepUpVerify)
	s.baseRouter.HandleFunc("/api/v1/mfa/webauthn/enroll/begin", s.handleWebAuthnEnrollBegin)
	s.baseRouter.HandleFunc("/api/v1/mfa/webauthn/enroll/finish", s.handleWebAuthnEnrollFinish)
	s.baseRouter.HandleFunc("/api/v1/mfa/webauthn/step-up/begin", s.handleWebAuthnStepUpBegin)
	s.baseRouter.HandleFunc("/api/v1/threat-feeds", s.handleThreatFeedsCollection)
	s.baseRouter.HandleFunc("/api/v1/threat-feeds/", s.handleThreatFeedSubroutes)
	s.baseRouter.HandleFunc("/api/v1/threat-intel/summary", s.handleThreatIntelSummary)
	s.baseRouter.HandleFunc("/api/v1/events/ingest", s.handleEventsIngest)
	s.baseRouter.HandleFunc("/api/v1/events/query", s.handleEventsQuery)
	s.baseRouter.HandleFunc("/api/v1/timelines/build", s.handleTimelineBuild)
	s.baseRouter.HandleFunc("/api/v1/db-audit/discovery", s.handleDBAuditDiscovery)
	s.baseRouter.HandleFunc("/api/v1/risk/notables", s.handleRiskNotables)
	s.baseRouter.HandleFunc("/api/v1/connections", s.handleConnectionsList)
	s.baseRouter.HandleFunc("/api/v1/connections/", s.handleConnectionDetail)
	s.baseRouter.HandleFunc("/api/v1/connections/top-talkers", s.handleTopTalkers)
	s.baseRouter.HandleFunc("/api/v1/behavioral/baselines", s.handleBehavioralBaselines)
	s.baseRouter.HandleFunc("/api/v1/behavioral/anomalies", s.handleBehavioralAnomalies)
	s.baseRouter.HandleFunc("/api/v1/behavioral/anomalies/", s.handleBehavioralAnomalyResource)
	s.baseRouter.HandleFunc("/api/v1/ip-behavior/overview", s.handleIPBehaviorOverview)
	s.baseRouter.HandleFunc("/api/v1/ip-behavior/countries", s.handleIPBehaviorCountries)
	s.baseRouter.HandleFunc("/api/v1/ip-behavior/countries/", s.handleIPBehaviorCountryDetail)
	s.baseRouter.HandleFunc("/api/v1/ip-behavior/ips/", s.handleIPBehaviorIPProfile)
	s.baseRouter.HandleFunc("/api/v1/ip-behavior/baselines", s.handleIPBehaviorBaselines)
	s.baseRouter.HandleFunc("/api/v1/offline-bundles", s.handleOfflineBundles)
	s.baseRouter.HandleFunc("/api/v1/offline-bundles/", s.handleOfflineBundleSubroutes)
	s.baseRouter.HandleFunc("/api/v1/webservers", s.handleWebservers)
	s.baseRouter.HandleFunc("/api/v1/webservers/", s.handleWebserverSubroutes)
	s.baseRouter.HandleFunc("/api/v1/fleet/health", s.handleFleetHealth)
	// SIEM Investigate / entity-search surface (Phase Investigate).
	s.baseRouter.HandleFunc("/api/v1/search", s.handleInvestigateSearch)
	s.baseRouter.HandleFunc("/api/v1/entities/", s.handleEntitySubroutes)
	s.baseRouter.HandleFunc("/api/v1/saved-searches", s.handleSavedSearchesCollection)
	s.baseRouter.HandleFunc("/api/v1/saved-searches/", s.handleSavedSearchSubroute)
	// Network security — operator-driven IP block enforcement (PR 3).
	s.baseRouter.HandleFunc("/api/v1/network/block-proposals", s.handleBlockProposals)
	s.baseRouter.HandleFunc("/api/v1/network/block-proposals/asn", s.handleCreateASNBlockProposals)
	s.baseRouter.HandleFunc("/api/v1/network/block-proposals/", s.handleBlockProposalSubroutes)
	s.baseRouter.HandleFunc("/api/v1/network/active-blocks", s.handleListActiveBlocks)
	s.baseRouter.HandleFunc("/api/v1/network/blocks/", s.handleNetworkBlocksSubroute)
	// Patch management — fleet OS package patching (PR 4).
	s.baseRouter.HandleFunc("/api/v1/patch/summary", s.handlePatchSummary)
	s.baseRouter.HandleFunc("/api/v1/patch/deployments", s.handlePatchDeployments)
	s.baseRouter.HandleFunc("/api/v1/patch/deployments/", s.handlePatchDeploymentSubroute)
	// Patch approval gate — operator approve→dispatch loop (S4 row 8 / D1
	// proper, bugs §3.1). Tenants whose patch_requires_approval flag is true
	// (the production default) park each deploy in patch_approvals; the
	// approve endpoint re-runs dispatchPatchModeToNode on green-light.
	s.baseRouter.HandleFunc("/api/v1/patch/approvals", s.handlePatchApprovalsCollection)
	s.baseRouter.HandleFunc("/api/v1/patch/approvals/", s.handlePatchApprovalSubroutes)
	// Patch management completion — Wave C: per-node config, maintenance
	// windows, Squid proxies.
	s.baseRouter.HandleFunc("/api/v1/patch/config", s.handlePatchConfig)
	s.baseRouter.HandleFunc("/api/v1/patch/offline/repository", s.handleOfflineRepository)
	s.baseRouter.HandleFunc("/api/v1/patch/offline/prepare", s.handleOfflinePreparation)
	s.baseRouter.HandleFunc("/api/v1/patch/online/prepare", s.handleOnlinePreparation)
	s.baseRouter.HandleFunc("/api/v1/patch/reviews", s.handlePatchGovernance)
	s.baseRouter.HandleFunc("/api/v1/patch/organization-policy", s.handlePatchOrganizationPolicy)
	s.baseRouter.HandleFunc("/api/v1/tenant-role-controls", s.handleTenantRoleControls)
	s.baseRouter.HandleFunc("/api/v1/patch/review-operations", s.handlePatchReviewOperations)
	s.baseRouter.HandleFunc("/api/v1/patch/automation-runs", s.handlePatchAutomation)
	s.baseRouter.HandleFunc("/api/v1/patch/maintenance-windows", s.handleMaintenanceWindowsCollection)
	s.baseRouter.HandleFunc("/api/v1/patch/maintenance-windows/", s.handleMaintenanceWindowSubroute)
	s.baseRouter.HandleFunc("/api/v1/patch/proxies", s.handleSquidProxiesCollection)
	s.baseRouter.HandleFunc("/api/v1/patch/proxies/", s.handleSquidProxySubroute)
	// Data classification / DLP (Sprint 2).
	s.baseRouter.HandleFunc("/api/v1/dlp/rules", s.handleDLPRulesCollection)
	s.baseRouter.HandleFunc("/api/v1/dlp/rules/", s.handleDLPRulesResource)
	s.baseRouter.HandleFunc("/api/v1/dlp/columns", s.handleDLPColumnsCollection)
	s.baseRouter.HandleFunc("/api/v1/dlp/findings", s.handleDLPFindingsCollection)
	s.baseRouter.HandleFunc("/api/v1/dlp/findings/", s.handleDLPFindingsResource)
	s.baseRouter.HandleFunc("/api/v1/dlp/seed-rules", s.handleDLPSeedRules)
	// Compliance evidence + audit reports + frameworks (Sprint 3).
	s.baseRouter.HandleFunc("/api/v1/compliance/evidence", s.handleComplianceEvidenceCollection)
	s.baseRouter.HandleFunc("/api/v1/compliance/evidence/", s.handleComplianceEvidenceResource)
	s.baseRouter.HandleFunc("/api/v1/compliance/frameworks", s.handleComplianceFrameworks)
	s.baseRouter.HandleFunc("/api/v1/compliance/reports", s.handleComplianceReportsCollection)
	s.baseRouter.HandleFunc("/api/v1/compliance/reports/", s.handleComplianceReportsResource)
	s.baseRouter.HandleFunc("/api/v1/compliance/reviews", s.handleComplianceReviewsCollection)
	s.baseRouter.HandleFunc("/api/v1/compliance/reviews/", s.handleComplianceReviewsResource)
	// Trust Center (public compliance portal).
	s.baseRouter.HandleFunc("/api/v1/trust/{name}", s.handleTrustCenterPublic)
	s.baseRouter.HandleFunc("/api/v1/trust/subprocessors", s.handleSubprocessorsCollection)
	s.baseRouter.HandleFunc("/api/v1/trust/subprocessors/{id}", s.handleSubprocessorResource)
	s.baseRouter.HandleFunc("/api/v1/trust/certifications", s.handleCertificationsCollection)
	s.baseRouter.HandleFunc("/api/v1/trust/certifications/{id}", s.handleCertificationResource)
	s.baseRouter.HandleFunc("/api/v1/trust/faq", s.handleFAQCollection)
	s.baseRouter.HandleFunc("/api/v1/trust/faq/{id}", s.handleFAQResource)
	s.baseRouter.HandleFunc("/api/v1/trust/incidents", s.handleIncidentsCollection)
	s.baseRouter.HandleFunc("/api/v1/trust/incidents/{id}", s.handleIncidentResource)
	// Misconduct & whistleblowing (UC7). The submit + intake-status + challenge
	// endpoints are public (auth middleware skips them); cases are gated by
	// roleInvestigator|roleAdmin inside the handler.
	s.baseRouter.HandleFunc("/api/v1/misconduct/submit", s.handleWhistleblowerSubmit)
	s.baseRouter.HandleFunc("/api/v1/misconduct/intake-status", s.handleIntakeStatus)
	s.baseRouter.HandleFunc("/api/v1/misconduct/challenge", s.handleWhistleblowerChallenge)
	s.baseRouter.HandleFunc("/api/v1/misconduct/cases", s.handleMisconductCasesCollection)
	s.baseRouter.HandleFunc("/api/v1/misconduct/cases/", s.handleMisconductCaseSubroutes)
	// Finacle integration (UC6).
	s.baseRouter.HandleFunc("/api/v1/finacle/connections", s.handleFinacleConnections)
	s.baseRouter.HandleFunc("/api/v1/finacle/connections/", s.handleFinacleConnectionSubroutes)
	s.baseRouter.HandleFunc("/api/v1/finacle/shift-configs", s.handleFinacleShiftConfigs)
	s.baseRouter.HandleFunc("/api/v1/finacle/shift-configs/", s.handleFinacleShiftConfigSubroutes)
	s.baseRouter.HandleFunc("/api/v1/finacle/profiles", s.handleFinacleProfiles)
	s.baseRouter.HandleFunc("/api/v1/finacle/profiles/", s.handleFinacleProfileSubroutes)
	s.baseRouter.HandleFunc("/api/v1/finacle/shift-rotate", s.handleFinacleShiftRotate)
	s.baseRouter.HandleFunc("/api/v1/aml/screen", s.handleAMLScreen)
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}

	resp := profileResponse{
		Subject: principal.Subject,
		Name:    principal.Name,
		Email:   principal.Email,
		Type:    principal.Type,
		Roles:   principal.Roles,
		Groups:  principal.Groups,
	}

	if s.store != nil && strings.TrimSpace(principal.Subject) != "" {
		user, err := s.store.GetUserByExternalID(r.Context(), principal.Subject)
		if err != nil {
			s.logger.Warn("lookup profile user", zap.Error(err))
		}
		var userID uuid.UUID
		if user != nil {
			userID = user.ID
			resp.User = &profileUserDetails{
				ID:          user.ID.String(),
				DisplayName: nullStringPtr(user.DisplayName),
				Email:       nullStringPtr(user.Email),
				CreatedAt:   user.CreatedAt.UTC().Format(time.RFC3339),
			}
		} else if strings.TrimSpace(principal.Email) != "" {
			// Password-authenticated local users use their email as the stable
			// lookup key while the auth principal subject is their UUID.
			local, localErr := s.store.GetLocalUserByEmail(r.Context(), principal.Email)
			if localErr != nil {
				s.logger.Warn("lookup local profile user", zap.Error(localErr))
			} else if local != nil {
				userID = local.ID
				displayName, email := local.DisplayName, local.Email
				resp.User = &profileUserDetails{
					ID:          local.ID.String(),
					DisplayName: &displayName,
					Email:       &email,
					CreatedAt:   local.CreatedAt.UTC().Format(time.RFC3339),
				}
			}
		}
		if userID != uuid.Nil {
			if roles, err := s.store.ListUserRoles(r.Context(), userID); err != nil {
				s.logger.Warn("list profile roles", zap.Error(err))
			} else if len(roles) > 0 {
				resp.StoredRoles = append([]string{}, roles...)
			}
			if permissions, err := s.store.GetUserPermissions(r.Context(), userID); err != nil {
				s.logger.Warn("get profile permissions", zap.Error(err))
			} else if permissions != nil {
				resp.Permissions = append([]string{}, permissions...)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Warn("encode profile response", zap.Error(err))
	}
}

func (s *Server) handleUsersCollection(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "user store unavailable", http.StatusServiceUnavailable)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.handleListUsers(w, r)
	default:
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleUserSubroutes(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "user store unavailable", http.StatusServiceUnavailable)
		return
	}

	idStr := strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/"), "/api/v1/users/")
	if strings.HasSuffix(idStr, "/directory-migration") {
		userID, err := uuid.Parse(strings.TrimSuffix(idStr, "/directory-migration"))
		if err != nil {
			http.Error(w, "invalid user id", 400)
			return
		}
		s.handleDirectoryIdentityMigration(w, r, userID)
		return
	}
	if strings.HasSuffix(idStr, "/authentication-migration") {
		userID, err := uuid.Parse(strings.TrimSuffix(idStr, "/authentication-migration"))
		if err != nil {
			http.Error(w, "invalid user id", 400)
			return
		}
		s.handleAuthenticationMigration(w, r, userID)
		return
	}
	if strings.HasSuffix(idStr, "/role-sources") {
		userID, err := uuid.Parse(strings.TrimSuffix(idStr, "/role-sources"))
		if err != nil {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}
		s.handleGlobalRoleSources(w, r, userID)
		return
	}
	userID, err := uuid.Parse(idStr)
	if err != nil {
		http.Error(w, "invalid user id", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.handleGetUser(w, r, userID)
	case http.MethodPatch:
		s.handleUpdateUserRoles(w, r, userID)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeGlobalRoleAdmin(w, r); !ok {
		return
	}

	limit, offset, err := parseLimitOffset(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	users, total, err := s.store.ListUsers(r.Context(), limit, offset)
	if err != nil {
		s.logger.Error("list users", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	resp := make([]userResponse, 0, len(users))
	for _, user := range users {
		state, roleErr := s.store.GetGlobalRoleState(r.Context(), user.ID)
		if roleErr != nil {
			s.logger.Warn("list roles for user", zap.Error(roleErr), zap.String("user_id", user.ID.String()))
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		resp = append(resp, userResponseFromModel(user, state))
	}

	payload := paginatedResponse[userResponse]{
		Data:       resp,
		Pagination: newPaginationMeta(total, limit, offset, len(resp)),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logger.Warn("encode users response", zap.Error(err))
	}
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	if _, ok := s.authorizeGlobalRoleAdmin(w, r); !ok {
		return
	}

	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.logger.Error("get user", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.NotFound(w, r)
		return
	}

	state, err := s.store.GetGlobalRoleState(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("list user roles", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(userResponseFromModel(*user, state)); err != nil {
		s.logger.Warn("encode user response", zap.Error(err))
	}
}

func (s *Server) handleUpdateUserRoles(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	principal, ok := s.authorizeGlobalRoleAdmin(w, r)
	if !ok {
		return
	}

	var req updateUserRolesRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := s.store.ReplaceGlobalRolesAuthorized(r.Context(), principalStorageUserID(s, r.Context(), principal), userID, req.ExpectedRevision, req.Roles); err != nil {
		if errors.Is(err, storage.ErrGovernanceConflict) {
			http.Error(w, "Global roles changed. Cancel, refresh the directory and review the current roles before saving again.", http.StatusConflict)
			return
		}
		if errors.Is(err, storage.ErrGlobalRoleAuthority) {
			http.Error(w, "Current global administrator authority is required; refresh your access before retrying.", http.StatusForbidden)
			return
		}
		if errors.Is(err, storage.ErrRoleSourceReviewRequired) {
			http.Error(w, "This editor cannot replace unreviewed or independently managed role sources. Review the grant origins and use source-specific actions.", http.StatusConflict)
			return
		}
		s.logger.Error("set user roles", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.logger.Error("get user after update", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.NotFound(w, r)
		return
	}

	state, err := s.store.GetGlobalRoleState(r.Context(), userID)
	if err != nil {
		s.logger.Error("list user roles after update", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(userResponseFromModel(*user, state)); err != nil {
		s.logger.Warn("encode updated user response", zap.Error(err))
	}

	s.recordAudit(r.Context(), principal, uuid.Nil, "user.roles.update", "user", userID.String(), map[string]any{
		"roles":         state.Roles,
		"role_revision": state.Revision,
	})
}

func (s *Server) handleRolesCollection(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "role store unavailable", http.StatusServiceUnavailable)
		return
	}

	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	if _, ok := s.authorizeGlobalRoleAdmin(w, r); !ok {
		return
	}

	roles, err := s.store.ListRoles(r.Context())
	if err != nil {
		s.logger.Error("list roles", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	resp := make([]roleResponse, 0, len(roles))
	for _, role := range roles {
		resp = append(resp, roleResponseFromModel(role))
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Warn("encode roles response", zap.Error(err))
	}
}

type profileResponse struct {
	Subject     string              `json:"subject"`
	Name        string              `json:"name"`
	Email       string              `json:"email"`
	Type        string              `json:"type"`
	Roles       []string            `json:"roles"`
	Groups      []string            `json:"groups"`
	Permissions []string            `json:"permissions,omitempty"`
	StoredRoles []string            `json:"stored_roles,omitempty"`
	User        *profileUserDetails `json:"user,omitempty"`
}

type userResponse struct {
	ID           string   `json:"id"`
	ExternalID   string   `json:"external_id"`
	DisplayName  *string  `json:"display_name,omitempty"`
	Email        *string  `json:"email,omitempty"`
	Roles        []string `json:"roles"`
	RoleScope    string   `json:"role_scope"`
	RoleRevision string   `json:"role_revision"`
	CreatedAt    string   `json:"created_at"`
}

func userResponseFromModel(u storage.User, state storage.GlobalRoleState) userResponse {
	return userResponse{
		ID:           u.ID.String(),
		ExternalID:   u.ExternalID,
		DisplayName:  nullStringPtr(u.DisplayName),
		Email:        nullStringPtr(u.Email),
		Roles:        uniqueRoleNames(state.Roles),
		RoleRevision: state.Revision,
		RoleScope:    "global",
		CreatedAt:    u.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func uniqueRoleNames(roles []string) []string {
	if len(roles) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(roles))
	seen := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		trimmed := strings.TrimSpace(role)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

type roleResponse struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
	BuiltIn     bool    `json:"built_in"`
	CreatedAt   string  `json:"created_at"`
}

func roleResponseFromModel(role storage.Role) roleResponse {
	return roleResponse{
		ID:          role.ID.String(),
		Name:        role.Name,
		Description: nullStringPtr(role.Description),
		BuiltIn:     storage.IsBuiltInRoleName(role.Name),
		CreatedAt:   role.CreatedAt.UTC().Format(time.RFC3339),
	}
}

type updateUserRolesRequest struct {
	Roles            []string `json:"roles"`
	RoleScope        string   `json:"role_scope"`
	ExpectedRevision string   `json:"expected_revision"`
}

func (r updateUserRolesRequest) validate() error {
	if r.RoleScope != "global" {
		return fmt.Errorf("role_scope must explicitly be global; tenant assignments use tenant role controls")
	}
	if r.ExpectedRevision == "" {
		return fmt.Errorf("expected_revision is required; reload current global roles")
	}
	if len(r.Roles) == 0 {
		return fmt.Errorf("roles are required")
	}
	for i, role := range r.Roles {
		trimmed := strings.TrimSpace(role)
		if trimmed == "" {
			return fmt.Errorf("roles[%d] cannot be empty", i)
		}
		r.Roles[i] = trimmed
	}
	return nil
}

type profileUserDetails struct {
	ID          string  `json:"id"`
	DisplayName *string `json:"display_name,omitempty"`
	Email       *string `json:"email,omitempty"`
	CreatedAt   string  `json:"created_at"`
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authorize(w, r)
	if !ok {
		return
	}

	resp := map[string]any{
		"message":   "pong",
		"principal": principal,
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Warn("encode ping response", zap.Error(err))
	}
}

func (s *Server) handleTenantsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleListTenants(w, r)
	case http.MethodPost:
		s.handleCreateTenant(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "tenant store unavailable", http.StatusServiceUnavailable)
		return
	}

	principal, ok := s.authorize(w, r, roleViewer)
	if !ok {
		return
	}

	limit, offset, err := parseLimitOffset(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	namePrefix := strings.TrimSpace(r.URL.Query().Get("name_prefix"))

	var tenants []storage.Tenant
	var total int
	if principal.Type != "user" {
		tenants, total, err = s.store.ListTenants(r.Context(), namePrefix, limit, offset)
	} else if accessStore, ok := s.store.(interface {
		ListAccessibleTenants(context.Context, uuid.UUID, []string, string, int, int) ([]storage.Tenant, int, error)
	}); ok {
		userID := principalStorageUserID(s, r.Context(), principal)
		if userID == uuid.Nil {
			http.Error(w, "tenant access gate unavailable", http.StatusServiceUnavailable)
			return
		}
		tenants, total, err = accessStore.ListAccessibleTenants(
			r.Context(),
			userID,
			principal.Roles,
			namePrefix,
			limit,
			offset,
		)
	} else {
		http.Error(w, "tenant access gate unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		s.logger.Error("list tenants", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	resp := make([]tenantResponse, 0, len(tenants))
	for _, t := range tenants {
		resp = append(resp, tenantResponseFromModel(t))
	}

	payload := paginatedResponse[tenantResponse]{
		Data:       resp,
		Pagination: newPaginationMeta(total, limit, offset, len(resp)),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logger.Warn("encode tenants response", zap.Error(err))
	}
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "tenant store unavailable", http.StatusServiceUnavailable)
		return
	}

	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}

	var req createTenantRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	tenant := &storage.Tenant{
		Name: strings.TrimSpace(req.Name),
	}

	created, err := s.store.CreateTenant(r.Context(), tenant)
	if err != nil {
		s.logger.Error("create tenant", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(tenantResponseFromModel(*created)); err != nil {
		s.logger.Warn("encode tenant response", zap.Error(err))
	}
	s.recordAudit(r.Context(), principal, created.ID, "tenant.create", "tenant", created.ID.String(), map[string]any{
		"name": created.Name,
	})
}

func (s *Server) handleTenantResource(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "tenant store unavailable", http.StatusServiceUnavailable)
		return
	}

	rest := strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/"), "/api/v1/tenants/")
	// Subroutes under a tenant: dispatch by suffix.
	if i := strings.Index(rest, "/"); i >= 0 {
		switch rest[i+1:] {
		case "event-filters":
			s.handleTenantEventFilters(w, r)
			return
		case "connector-policy":
			s.handleTenantConnectorPolicy(w, r)
			return
		case "remediation-config":
			s.handleTenantRemediationConfig(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}

	tenantID, err := uuid.Parse(rest)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.handleGetTenant(w, r, tenantID)
	case http.MethodPatch:
		s.handleUpdateTenant(w, r, tenantID)
	case http.MethodDelete:
		s.handleDeleteTenant(w, r, tenantID)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) {
	if _, ok := s.authorize(w, r, roleViewer); !ok {
		return
	}

	tenant, err := s.store.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.logger.Error("get tenant", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if tenant == nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(tenantResponseFromModel(*tenant)); err != nil {
		s.logger.Warn("encode tenant response", zap.Error(err))
	}
}

func (s *Server) handleUpdateTenant(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) {
	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}

	var req updateTenantRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	name := strings.TrimSpace(*req.Name)
	updated, err := s.store.UpdateTenant(r.Context(), tenantID, name)
	if err != nil {
		s.logger.Error("update tenant", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if updated == nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(tenantResponseFromModel(*updated)); err != nil {
		s.logger.Warn("encode tenant response", zap.Error(err))
	}
	s.recordAudit(r.Context(), principal, tenantID, "tenant.update", "tenant", tenantID.String(), map[string]any{
		"name": updated.Name,
	})
}

func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) {
	principal, ok := s.authorize(w, r, roleAdmin)
	if !ok {
		return
	}

	if err := s.store.DeleteTenant(r.Context(), tenantID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		s.logger.Error("delete tenant", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
	s.recordAudit(r.Context(), principal, tenantID, "tenant.delete", "tenant", tenantID.String(), nil)
}

type createTenantRequest struct {
	Name string `json:"name"`
}

func (r createTenantRequest) validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required")
	}
	return nil
}

type tenantResponse struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func tenantResponseFromModel(t storage.Tenant) tenantResponse {
	return tenantResponse{
		ID:        t.ID.String(),
		Name:      t.Name,
		CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339),
	}
}

type updateTenantRequest struct {
	Name *string `json:"name"`
}

func (r updateTenantRequest) validate() error {
	if r.Name == nil {
		return fmt.Errorf("name is required")
	}
	if strings.TrimSpace(*r.Name) == "" {
		return fmt.Errorf("name cannot be empty")
	}
	return nil
}

func (s *Server) handleNodesCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleListNodes(w, r)
	case http.MethodPost:
		s.handleCreateNode(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "node store unavailable", http.StatusServiceUnavailable)
		return
	}

	principal, ok := s.authorize(w, r, roleViewer)
	if !ok {
		return
	}

	limit, offset, err := parseLimitOffset(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var tenantID uuid.UUID
	var tenantIDs []uuid.UUID
	if tenantParam := strings.TrimSpace(r.URL.Query().Get("tenant_id")); tenantParam != "" {
		parsed, err := uuid.Parse(tenantParam)
		if err != nil {
			http.Error(w, "invalid tenant_id", http.StatusBadRequest)
			return
		}
		tenantID = parsed
		if !s.requireTenantAccess(w, r, principal, tenantID, roleViewer, roleOperator, roleInvestigator, roleAdmin) {
			return
		}
	} else {
		tenantIDs, err = s.accessibleTenantIDs(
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
			writeJSON(w, http.StatusOK, paginatedResponse[nodeResponse]{
				Data:       []nodeResponse{},
				Pagination: newPaginationMeta(0, limit, offset, 0),
			})
			return
		}
	}

	hostnamePrefix := strings.TrimSpace(r.URL.Query().Get("hostname_prefix"))

	var nodes []storage.Node
	var total int
	if tenantID != uuid.Nil {
		nodes, total, err = s.store.ListNodes(r.Context(), tenantID, hostnamePrefix, limit, offset)
	} else if scopedStore, ok := s.store.(interface {
		ListNodesForTenants(context.Context, []uuid.UUID, string, int, int) ([]storage.Node, int, error)
	}); ok {
		nodes, total, err = scopedStore.ListNodesForTenants(r.Context(), tenantIDs, hostnamePrefix, limit, offset)
	} else {
		http.Error(w, "tenant-scoped node store unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		s.logger.Error("list nodes", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	resp := make([]nodeResponse, 0, len(nodes))
	for _, n := range nodes {
		nodeResp := nodeResponseFromModel(n)
		s.attachNodeGeo(r.Context(), &nodeResp)
		resp = append(resp, nodeResp)
	}

	payload := paginatedResponse[nodeResponse]{
		Data:       resp,
		Pagination: newPaginationMeta(total, limit, offset, len(resp)),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logger.Warn("encode nodes response", zap.Error(err))
	}
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "node store unavailable", http.StatusServiceUnavailable)
		return
	}

	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}

	var req createNodeRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		http.Error(w, "invalid tenant_id", http.StatusBadRequest)
		return
	}
	tenant, err := s.store.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.logger.Error("get tenant", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if tenant == nil {
		http.Error(w, "tenant not found", http.StatusBadRequest)
		return
	}

	node := &storage.Node{
		TenantID: tenantID,
		Hostname: strings.TrimSpace(req.Hostname),
		OS:       toNullString(req.OS),
		Arch:     toNullString(req.Arch),
		PublicIP: toNullString(req.PublicIP),
	}

	created, err := s.store.CreateNode(r.Context(), node)
	if err != nil {
		s.logger.Error("create node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(nodeResponseFromModel(*created)); err != nil {
		s.logger.Warn("encode node response", zap.Error(err))
	}
	s.recordAudit(r.Context(), principal, tenantID, "node.create", "node", created.ID.String(), map[string]any{
		"hostname": created.Hostname,
	})
}

func (s *Server) handleNodeResource(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, "node store unavailable", http.StatusServiceUnavailable)
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/")
	trimmed = strings.Trim(trimmed, "/")
	segments := strings.Split(trimmed, "/")
	if len(segments) == 0 || segments[0] == "" {
		http.NotFound(w, r)
		return
	}

	nodeID, err := uuid.Parse(segments[0])
	if err != nil {
		http.Error(w, "invalid node id", http.StatusBadRequest)
		return
	}
	if len(segments) >= 2 && len(segments) <= 5 && segments[1] == "investigations" {
		s.handleServerInvestigation(w, r, nodeID, segments[2:])
		return
	}

	if len(segments) == 2 && segments[1] == "retire" {
		s.handleRetireNode(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "rotate-cert" {
		s.handleRotateCert(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "heartbeat" {
		s.handleNodeHeartbeat(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "update-agent" {
		s.handleNodeAgentUpdate(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "health" {
		s.handleNodeHealth(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "services" {
		s.handleNodeServices(w, r, nodeID)
		return
	}

	if len(segments) == 3 && segments[1] == "log-sources" && segments[2] == "approved" {
		s.handleNodeApprovedLogSources(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "packages" {
		s.handleNodePackages(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "app-dependencies" {
		s.handleNodeAppDependencies(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "vulnerabilities" {
		s.handleNodeVulnerabilities(w, r, nodeID)
		return
	}

	if len(segments) == 3 && segments[1] == "vulnerabilities" && segments[2] == "patch-plan" {
		s.handleNodeVulnerabilityPatchPlan(w, r, nodeID)
		return
	}

	if len(segments) == 2 && segments[1] == "documentation" {
		s.handleNodeDocumentation(w, r, nodeID, false)
		return
	}

	if len(segments) == 2 && segments[1] == "documentation.md" {
		s.handleNodeDocumentation(w, r, nodeID, true)
		return
	}

	if len(segments) == 2 && isNodeEventCaptureSegment(segments[1]) {
		s.handleNodeEventCapture(w, r, nodeID, segments[1])
		return
	}

	if len(segments) == 2 && segments[1] == "repair" {
		s.handleNodeRepair(w, r, nodeID)
		return
	}
	if len(segments) == 2 && segments[1] == "connectivity-test" {
		s.handleConnectivityTest(w, r, nodeID)
		return
	}
	if len(segments) == 2 && segments[1] == "isolation" {
		s.handleNodeIsolation(w, r, nodeID)
		return
	}
	if len(segments) == 2 && segments[1] == "target" {
		s.handleNodeTargetOverride(w, r, nodeID)
		return
	}

	if len(segments) != 1 {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.handleGetNode(w, r, nodeID)
	case http.MethodPatch:
		s.handleUpdateNode(w, r, nodeID)
	case http.MethodDelete:
		s.handleDeleteNode(w, r, nodeID)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	}
}

func isNodeEventCaptureSegment(segment string) bool {
	switch segment {
	case "flow-delta", "file-growth-delta", "resource-delta", "log-tail", "root-cause-findings":
		return true
	default:
		return false
	}
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID) {
	if _, ok := s.authorize(w, r, roleViewer); !ok {
		return
	}

	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		s.logger.Error("get node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if node == nil {
		http.NotFound(w, r)
		return
	}

	resp := nodeResponseFromModel(*node)
	s.attachNodeGeo(r.Context(), &resp)
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Warn("encode node response", zap.Error(err))
	}
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID) {
	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}

	var req updateNodeRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		s.logger.Error("get node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if node == nil {
		http.NotFound(w, r)
		return
	}

	if req.Hostname != nil {
		name := strings.TrimSpace(*req.Hostname)
		if name == "" {
			http.Error(w, "hostname cannot be empty", http.StatusBadRequest)
			return
		}
		node.Hostname = name
	}
	if req.OS != nil {
		node.OS = toNullString(req.OS)
	}
	if req.Arch != nil {
		node.Arch = toNullString(req.Arch)
	}
	if req.PublicIP != nil {
		node.PublicIP = toNullString(req.PublicIP)
	}

	updated := node
	if req.hasNodeFieldUpdate() {
		updated, err = s.store.UpdateNode(r.Context(), node)
		if err != nil {
			s.logger.Error("update node", zap.Error(err))
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if updated == nil {
			http.NotFound(w, r)
			return
		}
	}
	if req.Labels != nil {
		labels := preservePatchEvidence(node.Labels, *req.Labels)
		if err := s.store.UpdateNodeLabels(r.Context(), nodeID, labels); err != nil {
			s.logger.Error("update node labels", zap.Error(err))
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		refreshed, gerr := s.store.GetNode(r.Context(), nodeID)
		if gerr != nil {
			s.logger.Error("get node after label update", zap.Error(gerr))
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if refreshed == nil {
			http.NotFound(w, r)
			return
		}
		updated = refreshed
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(nodeResponseFromModel(*updated)); err != nil {
		s.logger.Warn("encode node response", zap.Error(err))
	}
	s.recordAudit(r.Context(), principal, updated.TenantID, "node.update", "node", nodeID.String(), map[string]any{
		"hostname": updated.Hostname,
	})
}

var allowedTargetTypes = map[string]bool{
	"personal_pc":       true,
	"workstation":       true,
	"laptop":            true,
	"server":            true,
	"vm":                true,
	"cloud_instance":    true,
	"domain_controller": true,
	"kiosk":             true,
	"unknown":           true,
}

type nodeTargetOverrideRequest struct {
	TargetType       string `json:"target_type"`
	OperatorOverride bool   `json:"operator_override"`
}

func (r nodeTargetOverrideRequest) validate() error {
	if strings.TrimSpace(r.TargetType) == "" {
		return fmt.Errorf("target_type is required")
	}
	if !allowedTargetTypes[r.TargetType] {
		return fmt.Errorf("invalid target_type: %q", r.TargetType)
	}
	return nil
}

func (s *Server) handleNodeTargetOverride(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID) {
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", http.MethodPatch)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}

	var req nodeTargetOverrideRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}
	if err := req.validate(); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}

	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		s.logger.Error("get node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if node == nil {
		http.NotFound(w, r)
		return
	}

	labels := map[string]any{}
	for k, v := range node.Labels {
		labels[k] = v
	}
	labels["target.type"] = req.TargetType
	labels["target.type_source"] = "operator_override"
	labels["target.classification_confidence"] = 100
	labels["target.operator_override_at"] = time.Now().UTC().Format(time.RFC3339)

	if err := s.store.UpdateNodeLabels(r.Context(), nodeID, labels); err != nil {
		s.logger.Error("update node labels", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	refreshed, gerr := s.store.GetNode(r.Context(), nodeID)
	if gerr != nil {
		s.logger.Error("get node after target override", zap.Error(gerr))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if refreshed == nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(nodeResponseFromModel(*refreshed)); err != nil {
		s.logger.Warn("encode node response", zap.Error(err))
	}
	s.recordAudit(r.Context(), principal, refreshed.TenantID, "node.target_override", "node", nodeID.String(), map[string]any{
		"target_type":       req.TargetType,
		"operator_override": req.OperatorOverride,
	})
}

func (s *Server) handleNodeIsolation(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}
	var req nodeIsolationRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	posture, err := req.validate(now)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}
	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		s.logger.Error("get node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if node == nil {
		http.NotFound(w, r)
		return
	}
	actor := strings.TrimSpace(principal.Email)
	if actor == "" {
		actor = strings.TrimSpace(principal.Name)
	}
	labels := applyNodeIsolationLabels(node.Labels, posture, actor, now)
	if err := s.store.UpdateNodeLabels(r.Context(), nodeID, labels); err != nil {
		s.logger.Error("update node isolation", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	refreshed, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		s.logger.Error("get node after isolation update", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if refreshed == nil {
		http.NotFound(w, r)
		return
	}
	s.recordAudit(r.Context(), principal, refreshed.TenantID, "node.isolation.update", "node", nodeID.String(), map[string]any{
		"mode":                 posture.Mode,
		"expires_at":           formatOptionalTime(posture.ExpiresAt),
		"allowed_applications": posture.AllowedApplications,
		"allowlist_cidrs":      posture.AllowlistCIDRs,
		"reason":               posture.Reason,
	})
	writeJSON(w, http.StatusOK, nodeResponseFromModel(*refreshed))
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request, nodeID uuid.UUID) {
	principal, ok := s.authorize(w, r, roleOperator, roleAdmin)
	if !ok {
		return
	}

	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		s.logger.Error("get node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if node == nil {
		http.NotFound(w, r)
		return
	}

	if err := s.store.DeleteNode(r.Context(), nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		s.logger.Error("delete node", zap.Error(err))
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
	s.recordAudit(r.Context(), principal, node.TenantID, "node.delete", "node", nodeID.String(), map[string]any{
		"hostname": node.Hostname,
	})
}

type createNodeRequest struct {
	TenantID string  `json:"tenant_id"`
	Hostname string  `json:"hostname"`
	OS       *string `json:"os"`
	Arch     *string `json:"arch"`
	PublicIP *string `json:"public_ip"`
}

func (r createNodeRequest) validate() error {
	if _, err := uuid.Parse(r.TenantID); err != nil {
		return fmt.Errorf("invalid tenant_id: %w", err)
	}
	if strings.TrimSpace(r.Hostname) == "" {
		return fmt.Errorf("hostname is required")
	}
	return nil
}

type targetClassificationResponse struct {
	Source     string   `json:"source"`
	Confidence int      `json:"confidence"`
	Evidence   []string `json:"evidence"`
}

type networkObservationResponse struct {
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	Source      string `json:"source"`
	FirstSeenAt string `json:"first_seen_at,omitempty"`
	LastSeenAt  string `json:"last_seen_at,omitempty"`
	Confidence  int    `json:"confidence"`
}

type nodeResponse struct {
	ID                  string                        `json:"id"`
	TargetID            string                        `json:"target_id"`
	TenantID            string                        `json:"tenant_id"`
	Hostname            string                        `json:"hostname"`
	OS                  *string                       `json:"os,omitempty"`
	Arch                *string                       `json:"arch,omitempty"`
	PublicIP            *string                       `json:"public_ip,omitempty"`
	State               string                        `json:"state"`
	LastSeenAt          *string                       `json:"last_seen_at,omitempty"`
	FirstScanAt         *string                       `json:"first_scan_at,omitempty"`
	Labels              map[string]any                `json:"labels"`
	AgentVersion        *string                       `json:"agent_version,omitempty"`
	CreatedAt           string                        `json:"created_at"`
	UpdatedAt           string                        `json:"updated_at"`
	ManagementMode      string                        `json:"management_mode"`
	TargetType          string                        `json:"target_type"`
	ReachabilityMode    string                        `json:"reachability_mode"`
	InstallContext      string                        `json:"install_context,omitempty"`
	MachineID           string                        `json:"machine_id,omitempty"`
	Classification      *targetClassificationResponse `json:"classification,omitempty"`
	NetworkObservations []networkObservationResponse  `json:"network_observations,omitempty"`
	IPGeo               *nodeIPGeoResponse            `json:"ip_geo,omitempty"`
}

func nodeResponseFromModel(n storage.Node) nodeResponse {
	meta := n.TargetMetadata()

	resp := nodeResponse{
		ID:               n.ID.String(),
		TargetID:         n.ID.String(),
		TenantID:         n.TenantID.String(),
		Hostname:         n.Hostname,
		OS:               nullStringPtr(n.OS),
		Arch:             nullStringPtr(n.Arch),
		PublicIP:         nullStringPtr(n.PublicIP),
		State:            n.State,
		AgentVersion:     nullStringPtr(n.AgentVersion),
		Labels:           n.Labels,
		CreatedAt:        n.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:        n.UpdatedAt.UTC().Format(time.RFC3339),
		ManagementMode:   meta.ManagementMode,
		TargetType:       meta.TargetType,
		ReachabilityMode: meta.ReachabilityMode,
		InstallContext:   meta.InstallContext,
	}
	if resp.Labels == nil {
		resp.Labels = map[string]any{}
	}
	if n.MachineID.Valid && strings.TrimSpace(n.MachineID.String) != "" {
		resp.MachineID = strings.TrimSpace(n.MachineID.String)
	} else if v, ok := resp.Labels["target.machine_id"]; ok {
		if s, ok := v.(string); ok && s != "" {
			resp.MachineID = s
		}
	} else if v, ok := resp.Labels["machine_id"]; ok {
		if s, ok := v.(string); ok && s != "" {
			resp.MachineID = s
		}
	}
	resp.Classification = &targetClassificationResponse{
		Source:     meta.Classification.Source,
		Confidence: meta.Classification.Confidence,
		Evidence:   meta.Classification.Evidence,
	}
	if len(meta.NetworkObservations) > 0 {
		obs := make([]networkObservationResponse, 0, len(meta.NetworkObservations))
		for _, o := range meta.NetworkObservations {
			obs = append(obs, networkObservationResponse{
				Kind:        o.Kind,
				Value:       o.Value,
				Source:      o.Source,
				FirstSeenAt: o.FirstSeenAt,
				LastSeenAt:  o.LastSeenAt,
				Confidence:  o.Confidence,
			})
		}
		resp.NetworkObservations = obs
	}
	if n.LastSeenAt != nil {
		ts := n.LastSeenAt.UTC().Format(time.RFC3339)
		resp.LastSeenAt = &ts
	}
	if n.FirstScanAt != nil {
		ts := n.FirstScanAt.UTC().Format(time.RFC3339)
		resp.FirstScanAt = &ts
	}
	return resp
}

type updateNodeRequest struct {
	Hostname *string         `json:"hostname"`
	OS       *string         `json:"os"`
	Arch     *string         `json:"arch"`
	PublicIP *string         `json:"public_ip"`
	Labels   *map[string]any `json:"labels"`
}

func (r updateNodeRequest) validate() error {
	if r.Hostname == nil && r.OS == nil && r.Arch == nil && r.PublicIP == nil && r.Labels == nil {
		return fmt.Errorf("at least one field must be provided")
	}
	if r.Hostname != nil && strings.TrimSpace(*r.Hostname) == "" {
		return fmt.Errorf("hostname cannot be empty")
	}
	return nil
}

func (r updateNodeRequest) hasNodeFieldUpdate() bool {
	return r.Hostname != nil || r.OS != nil || r.Arch != nil || r.PublicIP != nil
}

func toNullString(value *string) sql.NullString {
	if value == nil {
		return sql.NullString{}
	}
	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: trimmed, Valid: true}
}

func nullStringPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	value := ns.String
	return &value
}

var systemPrincipal = &auth.Principal{
	Type: "system",
	Name: "controlplane",
}

func (s *Server) systemActor() *auth.Principal {
	return systemPrincipal
}

func (s *Server) buildJobExecution(jobID uuid.UUID, jobType string, maxAttempts int) func(context.Context) error {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	return func(ctx context.Context) error {
		principal := s.systemActor()

		s.configureJobIntegrations()
		handler, ok := s.jobHandlers[jobType]
		if !ok {
			return fmt.Errorf("no handler registered for job type %s", jobType)
		}

		finish := metricsTrackJob(jobType)
		outcome := metricsStatusSuccess
		defer func() { finish(outcome) }()

		job, err := s.store.GetJob(ctx, jobID)
		if err != nil {
			outcome = metricsStatusError
			return fmt.Errorf("load job: %w", err)
		}
		if job == nil {
			outcome = metricsStatusFailure
			return fmt.Errorf("job %s not found", jobID)
		}
		currentAttempt := job.Retries + 1

		startFields := map[string]any{}
		if job.StartedAt == nil {
			startFields["started_at"] = time.Now()
		}
		startMsg := fmt.Sprintf("job started (attempt %d)", currentAttempt)
		if err := s.store.UpdateJobStatus(ctx, jobID, storage.JobStatusRunning, startMsg, startFields); err != nil {
			outcome = metricsStatusError
			return fmt.Errorf("update job running: %w", err)
		}
		s.recordAudit(ctx, principal, job.TenantID, "job.running", "job", job.ID.String(), map[string]any{
			"type":         job.Type,
			"attempt":      currentAttempt,
			"max_attempts": maxAttempts,
		})

		if err := handler(ctx, job); err != nil {
			outcome = metricsStatusFailure
			s.logger.Error("job execution failed",
				zap.String("job_type", jobType),
				zap.String("job_id", jobID.String()),
				zap.Int("attempt", currentAttempt),
				zap.Error(err),
			)

			retries := job.Retries + 1
			fields := map[string]any{"retries": retries}
			status := storage.JobStatusQueued
			msg := fmt.Sprintf("attempt %d/%d failed: %v", currentAttempt, maxAttempts, err)
			if currentAttempt >= maxAttempts {
				status = storage.JobStatusFailed
				fields["finished_at"] = time.Now()
				msg = fmt.Sprintf("job failed after %d attempts: %v", currentAttempt, err)
			}
			if storeErr := s.store.UpdateJobStatus(ctx, jobID, status, msg, fields); storeErr != nil {
				s.logger.Error("update job failed", zap.Error(storeErr))
			}
			failureMetadata := map[string]any{
				"type":         job.Type,
				"attempt":      currentAttempt,
				"max_attempts": maxAttempts,
				"retries":      retries,
				"error":        err.Error(),
			}
			if status == storage.JobStatusQueued {
				s.recordAudit(ctx, principal, job.TenantID, "job.retry_scheduled", "job", job.ID.String(), failureMetadata)
			} else {
				s.recordAudit(ctx, principal, job.TenantID, "job.failed", "job", job.ID.String(), failureMetadata)
			}
			return err
		}

		successFields := map[string]any{"finished_at": time.Now()}
		successMsg := "job completed"
		if currentAttempt > 1 {
			successMsg = fmt.Sprintf("job completed after %d attempts", currentAttempt)
		}
		if err := s.store.UpdateJobStatus(ctx, jobID, storage.JobStatusSucceeded, successMsg, successFields); err != nil {
			outcome = metricsStatusError
			return fmt.Errorf("update job success: %w", err)
		}
		s.recordAudit(ctx, principal, job.TenantID, "job.succeeded", "job", job.ID.String(), map[string]any{
			"type":         job.Type,
			"attempt":      currentAttempt,
			"max_attempts": maxAttempts,
		})

		outcome = metricsStatusSuccess
		return nil
	}
}

func (s *Server) durableJobTask(job *storage.Job, name string) worker.Task {
	task := worker.Task{
		Name:         name,
		Job:          s.buildJobExecution(job.ID, job.Type, job.MaxRetries),
		DurableJob:   worker.DurableJobRef{ID: job.ID.String(), Type: job.Type},
		MaxAttempts:  job.MaxRetries,
		RetryBackoff: s.cfg.Worker.RetryBackoff,
	}
	if task.MaxAttempts <= 0 {
		task.MaxAttempts = 1
	}
	return task
}

func (s *Server) registerDurableJobHandler() {
	registrar, ok := s.worker.(durableJobRegistrar)
	if !ok || registrar == nil {
		return
	}
	registrar.RegisterDurableJobHandler("*", s.executeDurableWorkerJob)
}

func (s *Server) executeDurableWorkerJob(ctx context.Context, ref worker.DurableJobRef) error {
	if s.store == nil {
		return errors.New("job store unavailable")
	}
	jobID, err := uuid.Parse(strings.TrimSpace(ref.ID))
	if err != nil {
		return fmt.Errorf("invalid durable job id: %w", err)
	}
	job, err := s.store.GetJob(ctx, jobID)
	if err != nil {
		return fmt.Errorf("load durable job: %w", err)
	}
	if job == nil {
		return fmt.Errorf("durable job %s not found", jobID)
	}
	jobType := strings.TrimSpace(ref.Type)
	if jobType == "" {
		jobType = job.Type
	}
	if job.Type != jobType {
		return fmt.Errorf("durable job type mismatch: payload=%s persisted=%s", jobType, job.Type)
	}
	return s.buildJobExecution(job.ID, job.Type, job.MaxRetries)(ctx)
}

func applyDorisMigrationsWithRetry(ctx context.Context, logger *zap.Logger, client *doris.Client, opts doris.MigrationOptions) error {
	var lastErr error
	for attempt := 1; ; attempt++ {
		if err := doris.ApplyMigrationsWithOptions(ctx, client, opts); err == nil {
			if attempt > 1 {
				logger.Info("doris migrations complete", zap.Int("attempt", attempt))
			}
			return nil
		} else {
			lastErr = err
			logger.Warn("doris migrations not ready; retrying", zap.Int("attempt", attempt), zap.Error(err))
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("doris migrations did not complete before startup timeout: %w", lastErr)
		case <-time.After(5 * time.Second):
		}
	}
}

// New constructs a Server with default routes and middleware.
func New(logger *zap.Logger, cfg *config.Config, store Store, worker TaskQueue) *Server {
	mux := http.NewServeMux()
	// /healthz is defined here as a closure so the post-construction Server
	// can plug in deep-storage health (Doris ping, writer health) below
	// without re-registering the route.
	var serverRef *Server
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		// Liveness only — we always 200 unless the binary is dead.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/healthz/deep", func(w http.ResponseWriter, r *http.Request) {
		if serverRef != nil && !serverRef.deepHealthy(r.Context()) {
			http.Error(w, "degraded", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	if cfg.Observability.EnableMetrics {
		path := cfg.Observability.MetricsPath
		if path == "" {
			path = "/metrics"
		}
		initServerMetrics()
		mux.Handle(path, promhttp.Handler())
	}

	var identityStore auth.IdentityStore
	if store != nil {
		if typed, ok := store.(auth.IdentityStore); ok {
			identityStore = typed
		}
	}

	authMW := auth.NewMiddleware(logger, cfg.TLS.RequireClientTLS, cfg.Auth, identityStore)

	protectedMux := notificationPathGuard(mux)
	httpServer := &http.Server{
		Addr: cfg.HTTP.Address,
		Handler: loggingMiddleware(logger,
			requestIDMiddleware(authMW.Wrap(protectedMux))),
		ReadTimeout:  cfg.HTTP.ReadTimeout,
		WriteTimeout: cfg.HTTP.WriteTimeout,
	}

	s := &Server{logger: logger, cfg: cfg, http: httpServer, store: store, worker: worker, authMW: authMW, baseRouter: mux, auditAsync: true, eventBus: eventbus.New(64)}
	s.webhookBridge = NewWebhookBridge(store, s.eventBus, logger, s.deliverWebhook)
	serverRef = s
	if cfg.OfflineContent.Enabled {
		if _, err := offlinebundle.LoadPublicKeyFile(cfg.OfflineContent.PublicKeyFile); err != nil {
			logger.Warn("offline content public key unavailable", zap.Error(err), zap.String("path", cfg.OfflineContent.PublicKeyFile))
		}
		s.offlineContentRoot = cfg.OfflineContent.RootDir
	}
	if client, err := amlservice.NewClient(amlservice.Config{
		BaseURL:            cfg.AML.BaseURL,
		APIKey:             cfg.AML.APIKey,
		Timeout:            cfg.AML.Timeout,
		AllowInsecure:      cfg.AML.AllowInsecure,
		InsecureSkipVerify: cfg.AML.InsecureSkipVerify,
	}); err == nil {
		s.amlClient = client
	} else if strings.TrimSpace(cfg.AML.BaseURL) != "" {
		logger.Warn("init aml service client", zap.Error(err))
	}

	// IP intelligence (Investigate + event ingest). Local DB-IP MMDB is
	// preferred for offline geo/ASN; AbuseIPDB is optional reputation
	// augmentation. ipquery remains a compatibility fallback only.
	if enabled, primary := ipintel.Validate(cfg.IPIntel); enabled {
		cache := ipintel.NewMemCache()
		if concrete, ok := store.(*storage.Store); ok && concrete != nil {
			cache = storage.NewIPIntelCache(concrete.DB())
		}
		s.ipIntel = ipintel.New(cfg.IPIntel, cache)
		if err := s.ipIntel.InitError(); err != nil {
			logger.Warn("ipintel local database partially unavailable", zap.Error(err))
		}
		logger.Info("ipintel enabled",
			zap.String("primary_provider", primary),
			zap.Bool("offline_geo", s.ipIntel.OfflineGeoEnabled()),
		)
	} else {
		logger.Info("ipintel disabled — configure IP_INTEL_CITY_MMDB/IP_INTEL_ASN_MMDB or ABUSEIPDB_API_KEY")
	}
	analyticsMode := effectiveAnalyticsMode(cfg)
	logger.Info("analytics backend selected", zap.String("mode", analyticsMode))
	if analyticsMode == analyticsModeSmall && strings.TrimSpace(cfg.Analytics.SQLiteDir) != "" {
		localStore, err := smallanalytics.Open(context.Background(), smallanalytics.Config{
			Dir:     cfg.Analytics.SQLiteDir,
			CacheMB: cfg.Analytics.CacheMB,
		})
		if err != nil {
			logger.Warn("small analytics sqlite store unavailable", zap.Error(err), zap.String("dir", cfg.Analytics.SQLiteDir))
		} else {
			s.localAnalytics = localStore
			logger.Info("small analytics sqlite store ready", zap.String("dir", cfg.Analytics.SQLiteDir))
		}
	}

	// Doris analytic store. Optional — when unconfigured or when the small
	// analytics mode is selected, ingest stays on Postgres + journal/rollups.
	if analyticsMode == analyticsModeOLAP && cfg.Doris.Enabled && cfg.Doris.DSN != "" {
		dorisCli, derr := doris.New(doris.Config{
			DSN:          cfg.Doris.DSN,
			HTTPEndpoint: cfg.Doris.HTTPEndpoint,
			Database:     cfg.Doris.Database,
			User:         cfg.Doris.User,
			Password:     cfg.Doris.Password,
		})
		if derr != nil {
			logger.Error("init doris client", zap.Error(derr))
		} else {
			dorisReady := true
			if cfg.Doris.ApplyMigrations {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				if mErr := applyDorisMigrationsWithRetry(ctx, logger, dorisCli, doris.MigrationOptions{ReplicationNum: cfg.Doris.ReplicationNum}); mErr != nil {
					logger.Error("apply doris migrations", zap.Error(mErr))
					dorisReady = false
				}
				cancel()
			}
			if dorisReady {
				s.dorisClient = dorisCli
				s.dorisWriter = doris.NewWriter(dorisCli, doris.WriterOptions{
					FlushInterval: 2 * time.Second,
					MaxBatchRows:  5000,
					Metrics:       doris.NewPrometheusReporter(nil),
					OnError: func(table string, e error) {
						logger.Warn("doris write", zap.String("table", table), zap.Error(e))
					},
				})
			} else {
				logger.Warn("doris writer disabled because migrations are not ready")
			}
		}
	}
	if sealer, err := secretbox.NewSealerFromConfig(cfg.Secrets.EncryptionKey); err != nil {
		logger.Warn("init secrets sealer", zap.Error(err))
	} else {
		s.sealer = sealer
	}
	if cfg.WebAuthn.RPID != "" && cfg.WebAuthn.RPOrigin != "" {
		wa, werr := mfa.NewWebAuthn(mfa.WebAuthnConfig{
			RPID:     cfg.WebAuthn.RPID,
			RPName:   cfg.WebAuthn.RPName,
			RPOrigin: cfg.WebAuthn.RPOrigin,
		})
		if werr != nil {
			logger.Warn("init webauthn", zap.Error(werr))
		} else {
			s.webauthn = wa
		}
	}
	s.configureJobIntegrations()
	s.registerDurableJobHandler()
	s.registerRoutes()

	if cfg.Jobs.Compliance.ScheduleEnabled {
		sched := NewComplianceScheduler(s)
		cronExpr := cfg.Jobs.Compliance.ScheduleCron
		if cronExpr == "" {
			cronExpr = "0 */6 * * *"
		}
		if err := sched.Start(cronExpr); err != nil {
			logger.Error("start compliance scheduler", zap.Error(err))
		} else {
			s.complianceScheduler = sched
		}
	}

	// Retention runs unconditionally — operators rely on it to keep
	// telemetry tables bounded. Hardcoded six-hour cron unless overridden.
	if store != nil {
		retention := NewRetentionScheduler(s)
		if err := retention.Start("0 */6 * * *"); err != nil {
			logger.Error("start retention scheduler", zap.Error(err))
		} else {
			s.retentionScheduler = retention
		}
	}

	if store != nil {
		replay := NewEventIngestReplayScheduler(s)
		if err := replay.Start(30*time.Second, 30*time.Second, 100); err != nil {
			logger.Error("start event ingest replay scheduler", zap.Error(err))
		} else {
			s.eventIngestReplay = replay
		}
	}

	if cfg.SIEMForwarding.Enabled {
		if err := s.startSIEMForwardingScheduler(); err != nil {
			logger.Error("start SIEM forwarding scheduler", zap.Error(err))
		}
	}

	if cfg.PrivateAccess.ImportSchedulerEnabled {
		privateAccess := NewPrivateAccessImportScheduler(s)
		if err := privateAccess.Start(cfg.PrivateAccess.ImportSchedulerInterval, cfg.PrivateAccess.ImportSchedulerLimit); err != nil {
			logger.Error("start private access import scheduler", zap.Error(err))
		} else {
			s.privateAccessScheduler = privateAccess
		}
	}

	if store != nil {
		ipBlocks := NewIPBlockExpiryScheduler(s)
		if err := ipBlocks.Start("* * * * *"); err != nil {
			logger.Error("start ip block expiry scheduler", zap.Error(err))
		} else {
			s.ipBlockExpiryScheduler = ipBlocks
		}
	}

	// Review reminder scheduler — sends reminders for upcoming compliance reviews.
	if store != nil {
		reviewReminder := NewReviewReminderScheduler(s)
		if err := reviewReminder.Start("0 9 * * *"); err != nil {
			logger.Error("start review reminder scheduler", zap.Error(err))
		} else {
			s.reviewReminderScheduler = reviewReminder
		}
	}

	// Health scheduler — hourly EWMA baselines + predictive scoring.
	// Runs unconditionally when the store is available; no config gate.
	if store != nil {
		health := NewHealthScheduler(s)
		if err := health.Start("@hourly"); err != nil {
			logger.Error("start health scheduler", zap.Error(err))
		} else {
			s.healthScheduler = health
		}
	}

	// Bastion proxy — opt-in. When enabled the proxy listens on
	// cfg.Bastion.ListenAddr, authenticates operators via tenant-CA-signed
	// SSH certs, dials the target node via the existing mTLS tunnel
	// (sshproxy.MTLSDialer), and emits bastion.session.{open,close}
	// events into the eventbus + Doris so the timeline links every
	// privileged session to the connection rows it produces.
	if cfg.Bastion.Enabled {
		if err := s.startBastionProxy(context.Background()); err != nil {
			logger.Error("start bastion proxy", zap.Error(err))
		}
	}

	if cfg.LDAP.Enabled {
		ldapCfg := auth.LDAPConfig{
			IdentityAttr:      cfg.LDAP.IdentityAttr,
			DirectoryID:       cfg.LDAP.DirectoryID,
			Enabled:           cfg.LDAP.Enabled,
			URL:               cfg.LDAP.URL,
			StartTLS:          cfg.LDAP.StartTLS,
			SkipVerify:        cfg.LDAP.SkipVerify,
			BindDN:            cfg.LDAP.BindDN,
			BindPassword:      cfg.LDAP.BindPassword,
			UserBaseDN:        cfg.LDAP.UserBaseDN,
			UserFilter:        cfg.LDAP.UserFilter,
			EligibilityFilter: cfg.LDAP.EligibilityFilter,
			GroupBaseDN:       cfg.LDAP.GroupBaseDN,
			GroupFilter:       cfg.LDAP.GroupFilter,
			GroupAttr:         cfg.LDAP.GroupAttr,
			EmailAttr:         cfg.LDAP.EmailAttr,
			NameAttr:          cfg.LDAP.NameAttr,
			GroupRoleMap:      cfg.LDAP.GroupRoleMap,
			DefaultRole:       cfg.LDAP.DefaultRole,
		}
		if p, err := auth.NewLDAPProvider(ldapCfg, logger); err != nil {
			logger.Error("init ldap provider", zap.Error(err))
		} else {
			s.ldapProvider = p
			// Missing source-aware storage must deny LDAP session authorization,
			// never silently omit the current-directory session guard.
			roleStore, _ := store.(auth.LDAPSessionRoleStore)
			authMW.SetLDAPSessionVerifier(auth.NewLDAPSessionVerifier(p, roleStore))
		}
	}

	return s
}

// Start begins serving HTTP requests.
func (s *Server) Start() error {
	s.startPatchReviewOperations()
	s.startEnrollmentReaper()
	s.startCorrelationEngine()
	s.startBehavioralRollup()
	s.startThreatIntelManager()
	s.startLogDumpMaintenance()
	s.webhookBridge.Start(context.Background())

	if !s.cfg.TLS.Enabled {
		return s.http.ListenAndServe()
	}

	tlsConfig, err := s.buildTLSConfig()
	if err != nil {
		return err
	}
	s.http.TLSConfig = tlsConfig

	return s.http.ListenAndServeTLS(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
}

// Stop gracefully shuts down the HTTP server and compliance scheduler.
func (s *Server) Stop(ctx context.Context) error {
	if s.patchReviewStop != nil {
		s.patchReviewStop()
	}
	s.stopLogDumpMaintenance()
	if s.webhookBridge != nil {
		s.webhookBridge.Stop()
	}
	if s.complianceScheduler != nil {
		s.complianceScheduler.Stop()
	}
	if s.retentionScheduler != nil {
		s.retentionScheduler.Stop()
	}
	if s.eventIngestReplay != nil {
		s.eventIngestReplay.Stop()
	}
	if s.siemForwardingScheduler != nil {
		s.siemForwardingScheduler.Stop()
	}
	if s.privateAccessScheduler != nil {
		s.privateAccessScheduler.Stop()
	}
	if s.ipBlockExpiryScheduler != nil {
		s.ipBlockExpiryScheduler.Stop()
	}
	if s.healthScheduler != nil {
		s.healthScheduler.Stop()
	}
	if s.threatIntelStop != nil {
		s.threatIntelStop()
	}
	if closer, ok := s.ipBehaviorWindows.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	if s.localAnalytics != nil {
		_ = s.localAnalytics.Close()
	}
	if s.ipIntel != nil {
		_ = s.ipIntel.Close()
	}
	s.stopEnrollmentReaper()
	shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.http.Shutdown(shutdownCtx)
}

func loggingMiddleware(logger *zap.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(ww, r)
		fields := []zap.Field{
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.Int("status", ww.status),
			zap.Int64("bytes", ww.bytes),
			zap.Duration("duration", time.Since(start)),
		}
		if requestID, ok := requestIDFromContext(r.Context()); ok {
			fields = append(fields, zap.String("request_id", requestID))
		}
		logger.Info("http request",
			fields...,
		)
	})
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := strings.TrimSpace(r.Header.Get(requestIDHeader))
		if requestID == "" {
			requestID = uuid.NewString()
		}
		ctx := context.WithValue(r.Context(), contextKeyRequestID, requestID)
		w.Header().Set(requestIDHeader, requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	val := ctx.Value(contextKeyRequestID)
	if requestID, ok := val.(string); ok && strings.TrimSpace(requestID) != "" {
		return requestID, true
	}
	return "", false
}

func (s *Server) buildTLSConfig() (*tls.Config, error) {
	if s.cfg.TLS.CertFile == "" || s.cfg.TLS.KeyFile == "" {
		return nil, fmt.Errorf("tls enabled but cert/key not configured")
	}

	cert, err := tls.LoadX509KeyPair(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server key pair: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}

	// Three modes:
	//  • RequireClientTLS=true                       → require + verify client cert
	//  • RequireClientTLS=false + ClientCAFile set   → verify if given (mixed clients:
	//    UI uses bearer/cookie, agent presents a cert)
	//  • RequireClientTLS=false + no ClientCAFile    → don't request a client cert
	if s.cfg.TLS.ClientCAFile != "" {
		caPEM, err := os.ReadFile(s.cfg.TLS.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("append client ca certs failed")
		}
		tlsCfg.ClientCAs = pool
		if s.cfg.TLS.RequireClientTLS {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if s.cfg.TLS.RequireClientTLS {
		return nil, fmt.Errorf("client TLS required but client_ca_file missing")
	}

	return tlsCfg, nil
}

type responseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

// Unwrap lets http.ResponseController reach the connection's deadline controls.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Flush implements http.Flusher by delegating to the underlying ResponseWriter.
// Without this, SSE handlers that do w.(http.Flusher) receive ok=false and
// return 500 "streaming unsupported" because loggingMiddleware wraps every
// request in *responseWriter, hiding the underlying Flusher implementation.
func (w *responseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}
