package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
)

type serverForensicArtifactStore interface {
	ForensicLogIdentity(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (string, string, time.Time, error)
	AppendServerForensicArtifact(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, *storage.ServerForensicArtifact) error
	ListServerForensicArtifacts(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) ([]storage.ServerForensicArtifact, error)
	GetServerForensicArtifact(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID) (storage.ServerForensicArtifact, error)
}

type forensicWindowsEvent struct {
	XMLName xml.Name `xml:"http://schemas.microsoft.com/win/2004/08/events/event Event"`
	System  struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
		RecordID uint64 `xml:"EventRecordID"`
		Created  struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
}

func forensicDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func matchForensicWindowsEvent(data []byte, channel, provider, host string, observedAt time.Time) (json.RawMessage, error) {
	// Inspect a single event and preserve the bytes supplied by the acquisition.
	var event forensicWindowsEvent
	d := xml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&event); err != nil {
		return nil, err
	}
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if trailing, ok := token.(xml.CharData); !ok || strings.TrimSpace(string(trailing)) != "" {
			return nil, errors.New("expected a single Windows event")
		}
	}
	system := event.System
	stamp, err := time.Parse(time.RFC3339Nano, system.Created.SystemTime)
	if err != nil || system.RecordID == 0 || channel == "" || provider == "" || host == "" ||
		!strings.EqualFold(channel, system.Channel) || !strings.EqualFold(provider, system.Provider.Name) ||
		!strings.EqualFold(host, system.Computer) || stamp.Sub(observedAt).Abs() >= time.Microsecond {
		return nil, errors.New("Windows event does not match retained channel, provider, computer and timestamp")
	}
	return json.Marshal(map[string]any{"method": "operator_uploaded_windows_event_xml", "match": "retained_channel_provider_computer_timestamp", "channel": system.Channel, "provider": system.Provider.Name, "computer": system.Computer, "windows_record_id": strconv.FormatUint(system.RecordID, 10), "observed_at": stamp.UTC()})
}

func (s *Server) handleServerForensicArtifacts(w http.ResponseWriter, r *http.Request, principal *auth.Principal, node *storage.Node, investigation uuid.UUID, record storage.ServerInvestigationRecord, path []string) {
	ctx := r.Context()
	roles := []string{roleOperator, roleInvestigator, roleCISO, roleAdmin}
	if r.Method == http.MethodPost {
		roles = []string{roleOperator, roleInvestigator, roleAdmin}
	}
	if !s.requireTenantAccess(w, r, principal, node.TenantID, roles...) {
		return
	}
	actor := principalStorageUserID(s, ctx, principal)
	if actor == uuid.Nil {
		http.Error(w, "A named user is required.", http.StatusForbidden)
		return
	}
	store, ok := s.store.(serverForensicArtifactStore)
	if !ok {
		http.Error(w, "Evidence storage unavailable.", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet && len(path) == 0 {
		items, err := store.ListServerForensicArtifacts(ctx, node.TenantID, node.ID, investigation)
		if err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
		return
	}
	if r.Method == http.MethodGet && len(path) == 1 {
		id, err := uuid.Parse(path[0])
		if err != nil {
			http.NotFound(w, r)
			return
		}
		item, err := store.GetServerForensicArtifact(ctx, node.TenantID, node.ID, investigation, id)
		if err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		if forensicDigest(item.Content) != item.SHA256 {
			s.recordAudit(ctx, principal, node.TenantID, "server_forensics.integrity_failed", "server_forensic_artifact", id.String(), map[string]any{"investigation_id": investigation})
			http.Error(w, "Stored bytes do not match the capture receipt.", http.StatusConflict)
			return
		}
		s.recordAudit(ctx, principal, node.TenantID, "server_forensics.verified", "server_forensic_artifact", id.String(), map[string]any{"investigation_id": investigation, "sha256": item.SHA256})
		if r.URL.Query().Get("download") == "1" {
			extension := ".xml"
			if item.Kind == "pdf" {
				extension = ".pdf"
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="forensic-`+id.String()+extension+`"`)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			s.recordAudit(ctx, principal, node.TenantID, "server_forensics.downloaded", "server_forensic_artifact", id.String(), map[string]any{"investigation_id": investigation, "sha256": item.SHA256})
			_, _ = w.Write(item.Content)
			return
		}
		writeJSON(w, http.StatusOK, item)
		return
	}
	if r.Method != http.MethodPost || len(path) != 0 {
		http.NotFound(w, r)
		return
	}
	revision, err := strconv.Atoi(r.URL.Query().Get("revision"))
	if err != nil || revision != record.Revision {
		http.Error(w, "Investigation changed. Reload before preserving evidence.", http.StatusConflict)
		return
	}
	kind := r.URL.Query().Get("kind")
	limit := int64(512 << 10)
	if kind == "pdf" {
		limit = 10 << 20
	} else if kind != "windows_event_xml" {
		http.Error(w, "Unsupported artifact kind.", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		http.Error(w, "Artifact exceeds the upload limit or could not be read.", http.StatusRequestEntityTooLarge)
		return
	}
	item := storage.ServerForensicArtifact{ID: uuid.New(), Revision: revision, Kind: kind, ActorID: actor, SHA256: forensicDigest(body), Content: body, Provenance: json.RawMessage(`{"method":"browser_generated_pdf","integrity_scope":"registered_bytes_only"}`)}
	if kind == "pdf" {
		if !bytes.HasPrefix(body, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimSpace(body), []byte("%%EOF")) {
			http.Error(w, "Upload a complete PDF.", http.StatusBadRequest)
			return
		}
	} else {
		evidence, err := uuid.Parse(r.URL.Query().Get("evidence_id"))
		if err != nil || evidence == uuid.Nil {
			http.Error(w, "Select a retained Windows log.", http.StatusBadRequest)
			return
		}
		var snapshot serverInvestigation
		if err := json.Unmarshal(record.Document, &snapshot); err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		belongs := false
		for _, entry := range snapshot.Timeline {
			if entry.ID == evidence.String() && strings.HasPrefix(entry.Source, "Telemetry log") {
				belongs = true
				break
			}
		}
		if !belongs {
			http.Error(w, "The log is outside this investigation snapshot.", http.StatusBadRequest)
			return
		}
		channel, provider, observedAt, err := store.ForensicLogIdentity(ctx, node.TenantID, node.ID, evidence)
		if err != nil {
			s.serverInvestigationError(w, err)
			return
		}
		item.Provenance, err = matchForensicWindowsEvent(body, channel, provider, node.Hostname, observedAt)
		if err != nil {
			http.Error(w, "The XML could not be matched to the retained Windows event.", http.StatusBadRequest)
			return
		}
		item.EvidenceID = &evidence
	}
	if err = store.AppendServerForensicArtifact(ctx, node.TenantID, node.ID, investigation, &item); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "The investigation changed or this original already has a receipt.", http.StatusConflict)
			return
		}
		s.serverInvestigationError(w, err)
		return
	}
	s.recordAudit(ctx, principal, node.TenantID, "server_forensics.preserved", "server_forensic_artifact", item.ID.String(), map[string]any{"investigation_id": investigation, "revision": revision, "kind": kind, "sha256": item.SHA256, "size": item.Size})
	writeJSON(w, http.StatusCreated, item)
}
