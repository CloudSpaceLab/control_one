package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/CloudSpaceLab/control_one/controlplane/internal/auth"
	"github.com/CloudSpaceLab/control_one/controlplane/internal/storage"
	"github.com/google/uuid"
)

type directoryMigrationStore interface {
	ReadDirectoryMigrationState(context.Context, uuid.UUID) (storage.DirectoryMigrationState, error)
	MigrateDirectoryIdentity(context.Context, uuid.UUID, uuid.UUID, string, string, string) error
}

func (s *Server) handleDirectoryIdentityMigration(w http.ResponseWriter, r *http.Request, user uuid.UUID) {
	principal, ok := s.authorizeGlobalRoleAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(405)
		return
	}
	store, ok := s.store.(directoryMigrationStore)
	reader, providerOK := s.ldapProvider.(auth.LDAPSessionRoleReader)
	if !ok || !providerOK {
		http.Error(w, "Directory identity review is unavailable.", 503)
		return
	}
	state, err := store.ReadDirectoryMigrationState(r.Context(), user)
	if errors.Is(err, storage.ErrRoleSourceReviewRequired) {
		http.Error(w, "This account is not an eligible legacy LDAP identity.", 409)
		return
	}
	if err != nil {
		http.Error(w, "Current directory account evidence is unavailable.", 503)
		return
	}
	identity, err := reader.ReadSessionIdentity(r.Context(), state.Email)
	if err != nil || identity == nil || identity.IdentityKey == "" {
		http.Error(w, "Current directory identity could not be verified. No migration applied.", 503)
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"email": state.Email, "revision": state.Revision, "identity_key": identity.IdentityKey, "directory_dn": identity.DN})
		return
	}
	var req struct {
		Revision string `json:"expected_revision"`
		Key      string `json:"expected_identity_key"`
		Reason   string `json:"reason"`
		Preserve bool   `json:"preserve_existing_grants"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || !req.Preserve || len(strings.TrimSpace(req.Reason)) < 10 || len(req.Reason) > 2000 || req.Revision == "" || req.Key == "" {
		http.Error(w, "Reviewed identity, current revision, explicit grant preservation and reason required.", 400)
		return
	}
	if req.Key != identity.IdentityKey || req.Revision != state.Revision {
		http.Error(w, "Directory identity or account evidence changed. Refresh and review again.", 409)
		return
	}
	err = store.MigrateDirectoryIdentity(r.Context(), principalStorageUserID(s, r.Context(), principal), user, req.Revision, req.Key, req.Reason)
	switch {
	case errors.Is(err, storage.ErrGlobalRoleAuthority):
		http.Error(w, "Current independent global administrator required.", 403)
	case errors.Is(err, storage.ErrRoleSourceReviewRequired), errors.Is(err, storage.ErrGovernanceConflict):
		http.Error(w, "Account or grant evidence changed or conflicts. Refresh and review again.", 409)
	case err != nil:
		http.Error(w, "Directory migration could not be committed.", 500)
	default:
		writeJSON(w, 200, map[string]any{"migrated": true, "detail": "Directory identity bound. Existing grants and deadlines preserved; existing sessions revoked. Sign in again."})
	}
}
