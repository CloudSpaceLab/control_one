package storage

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
)

type ServerInvestigationRecord struct {
	Revision int             `json:"revision"`
	Document json.RawMessage `json:"document"`
}

func (s *Store) ListServerInvestigations(ctx context.Context, tenant, node uuid.UUID) ([]ServerInvestigationRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
  SELECT revision, document - 'timeline' - 'inventory'
  FROM server_investigations WHERE tenant_id=$1 AND node_id=$2
  ORDER BY updated_at DESC, id`, tenant, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ServerInvestigationRecord{}
	for rows.Next() {
		var record ServerInvestigationRecord
		if err := rows.Scan(&record.Revision, &record.Document); err != nil {
			return nil, err
		}
		items = append(items, record)
	}
	return items, rows.Err()
}

func (s *Store) GetServerInvestigation(ctx context.Context, tenant, node, id uuid.UUID) (ServerInvestigationRecord, error) {
	var record ServerInvestigationRecord
	err := s.db.QueryRowContext(ctx, `
  SELECT revision, document FROM server_investigations
  WHERE tenant_id=$1 AND node_id=$2 AND id=$3`, tenant, node, id).Scan(&record.Revision, &record.Document)
	return record, err
}

func (s *Store) SaveServerInvestigation(ctx context.Context, tenant, node, id uuid.UUID, record ServerInvestigationRecord) (int, error) {
	var revision int
	if record.Revision == 0 {
		err := s.db.QueryRowContext(ctx, `
   INSERT INTO server_investigations (tenant_id,node_id,id,document)
   VALUES ($1,$2,$3,$4) RETURNING revision`, tenant, node, id, record.Document).Scan(&revision)
		return revision, err
	}
	err := s.db.QueryRowContext(ctx, `
  UPDATE server_investigations SET revision=revision+1, document=$4, updated_at=now()
  WHERE tenant_id=$1 AND node_id=$2 AND id=$3 AND revision=$5 RETURNING revision`,
		tenant, node, id, record.Document, record.Revision).Scan(&revision)
	return revision, err
}
