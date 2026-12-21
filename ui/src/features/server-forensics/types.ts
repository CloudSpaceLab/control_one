export type ServerEvidence = {
  id: string;
  source: string;
  observed_at: string;
  summary: string;
  windows?: WindowsEventIdentity;
  message_retained?: boolean;
  excerpt_truncated?: boolean;
  origin?: { ip: string; country_code: string; country?: string; source: string; dataset_version: string };
  socket?: { process: string; pid?: number; path?: string; local_address?: string; port: number; classification?: string };
};

export type WindowsEventIdentity = {
  event_id?: string;
  record_id?: string;
  provider?: string;
  channel?: string;
  computer?: string;
  timestamp?: string;
};

export const forensicReportModes = {
  executive: 'Executive Security Report',
  soc: 'SOC Investigation Report',
  full: 'Full Forensic Evidence Report',
} as const;
export type ForensicReportMode = keyof typeof forensicReportModes;

export type ServerEvidenceCoverage = {
  source: string;
  state: string;
  note: string;
  included?: number;
  retained?: number;
  earliest?: string;
  latest?: string;
};

export type ServerInvestigation = {
  revision: number;
  document: {
    id: string;
    node_id: string;
    title?: string;
    server: string;
    os: string;
    start: string;
    end: string;
    captured_at: string;
    analyst: string;
    state: 'Draft' | 'Pending supervisor review' | 'Returned' | 'Approved' | 'Trashed';
    timeline: ServerEvidence[];
    inventory: ServerEvidence[];
    coverage: ServerEvidenceCoverage[];
    collector_gaps?: { name: string; state: string; backoff_reason?: string }[];
    collector_state_available?: boolean;
    last_agent_heartbeat?: string;
    findings?: string;
    assessment?: InvestigationAssessment;
    evidence_ids?: string[];
    reviews?: { reviewer: string; action: string; note?: string; at: string; reviewed_revision: number }[];
  };
};

export type InvestigationAssessment = {
  disposition: 'undetermined' | 'benign' | 'suspicious' | 'confirmed_incident';
  severity: 'undetermined' | 'informational' | 'low' | 'medium' | 'high' | 'critical';
  confidence: 'undetermined' | 'low' | 'medium' | 'high';
  impact: string;
  next_action: string;
};

export const unknownAssessment: InvestigationAssessment = {
  disposition: 'undetermined', severity: 'undetermined', confidence: 'undetermined', impact: '', next_action: '',
};

export function assessmentLabel(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1).replaceAll('_', ' ');
}

export type InvestigationAction = 'save' | 'submit' | 'approve' | 'return' | 'trash' | 'restore';
export type ForensicArtifact = {
  id: string;
  revision: number;
  kind: 'windows_event_xml' | 'pdf';
  evidence_id?: string;
  actor_id: string;
  captured_at: string;
  sha256: string;
  size: number;
  provenance: { windows_record_id?: string };
};
export type InvestigationUpdate = {
  revision: number;
  action: InvestigationAction;
  findings: string;
  assessment?: InvestigationAssessment;
  evidence_ids: string[];
  note: string;
};
