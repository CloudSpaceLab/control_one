CREATE TABLE server_forensic_artifacts (
    id UUID PRIMARY KEY,
    investigation_id UUID NOT NULL REFERENCES server_investigations(id),
    investigation_revision INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('windows_event_xml', 'pdf')),
    evidence_id UUID,
    actor_id UUID NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    provenance JSONB NOT NULL DEFAULT '{}',
    content BYTEA NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 10485760),
    CHECK ((kind = 'windows_event_xml') = (evidence_id IS NOT NULL))
);
CREATE UNIQUE INDEX server_forensic_artifact_original ON server_forensic_artifacts(investigation_id, evidence_id) WHERE kind = 'windows_event_xml';
CREATE INDEX server_forensic_artifact_order ON server_forensic_artifacts(investigation_id, captured_at DESC, id);
