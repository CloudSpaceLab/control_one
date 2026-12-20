package storage

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type ServerForensicArtifact struct {
	ID         uuid.UUID       `json:"id"`
	Revision   int             `json:"revision"`
	Kind       string          `json:"kind"`
	EvidenceID *uuid.UUID      `json:"evidence_id,omitempty"`
	ActorID    uuid.UUID       `json:"actor_id"`
	CapturedAt time.Time       `json:"captured_at"`
	SHA256     string          `json:"sha256"`
	Size       int             `json:"size"`
	Provenance json.RawMessage `json:"provenance"`
	Content    []byte          `json:"-"`
}

func (s *Store) ForensicLogIdentity(ctx context.Context, tenant, node, evidence uuid.UUID) (channel, provider string, timestamp time.Time, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(log_source, ''), COALESCE(log_program, ''), timestamp
 FROM telemetry_logs WHERE tenant_id=$1 AND node_id=$2 AND id=$3`, tenant, node, evidence).Scan(&channel, &provider, &timestamp)
	return
}

func (s *Store) AppendServerForensicArtifact(ctx context.Context, tenant, node, investigation uuid.UUID, item *ServerForensicArtifact) error {
	return s.db.QueryRowContext(ctx, `
 INSERT INTO server_forensic_artifacts(id, investigation_id, investigation_revision, kind, evidence_id, actor_id, sha256, provenance, content)
 SELECT $5, id, revision, $6, $7, $8, $9, $10, $11 FROM server_investigations
 WHERE tenant_id=$1 AND node_id=$2 AND id=$3 AND revision=$4
 ON CONFLICT DO NOTHING RETURNING captured_at, octet_length(content)`,
		tenant, node, investigation, item.Revision, item.ID, item.Kind, item.EvidenceID, item.ActorID, item.SHA256, item.Provenance, item.Content).Scan(&item.CapturedAt, &item.Size)
}

const forensicArtifactColumns = `a.id, a.investigation_revision, a.kind, a.evidence_id, a.actor_id,
 a.captured_at, a.sha256, octet_length(a.content), a.provenance`

func scanForensicArtifact(row interface{ Scan(...any) error }, item *ServerForensicArtifact, includeContent bool) error {
	var evidence uuid.NullUUID
	args := []any{&item.ID, &item.Revision, &item.Kind, &evidence, &item.ActorID, &item.CapturedAt, &item.SHA256, &item.Size, &item.Provenance}
	if includeContent {
		args = append(args, &item.Content)
	}
	if err := row.Scan(args...); err != nil {
		return err
	}
	if evidence.Valid {
		item.EvidenceID = &evidence.UUID
	}
	return nil
}

func (s *Store) ListServerForensicArtifacts(ctx context.Context, tenant, node, investigation uuid.UUID) ([]ServerForensicArtifact, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+forensicArtifactColumns+` FROM server_forensic_artifacts a
 JOIN server_investigations i ON i.id=a.investigation_id
 WHERE i.tenant_id=$1 AND i.node_id=$2 AND i.id=$3 ORDER BY a.captured_at DESC,a.id LIMIT 200`, tenant, node, investigation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ServerForensicArtifact{}
	for rows.Next() {
		var item ServerForensicArtifact
		if err := scanForensicArtifact(rows, &item, false); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) GetServerForensicArtifact(ctx context.Context, tenant, node, investigation, id uuid.UUID) (ServerForensicArtifact, error) {
	var item ServerForensicArtifact
	row := s.db.QueryRowContext(ctx, `SELECT `+forensicArtifactColumns+`,a.content FROM server_forensic_artifacts a
 JOIN server_investigations i ON i.id=a.investigation_id
 WHERE i.tenant_id=$1 AND i.node_id=$2 AND i.id=$3 AND a.id=$4`, tenant, node, investigation, id)
	err := scanForensicArtifact(row, &item, true)
	return item, err
}
