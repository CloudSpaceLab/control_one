package auth

import (
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestLDAPEligibilityRequiresVerifiedTransportAndServiceIdentity(t *testing.T) {
	cfg := LDAPConfig{Enabled: true, URL: "ldap://directory.example.invalid", UserBaseDN: "dc=example,dc=invalid", EligibilityFilter: "(employeeType=active)"}
	_, err := NewLDAPProvider(cfg, zap.NewNop())
	require.ErrorContains(t, err, "certificate-verified")
	cfg.StartTLS = true
	_, err = NewLDAPProvider(cfg, zap.NewNop())
	require.ErrorContains(t, err, "service identity")
	cfg.BindDN = "cn=service,dc=example,dc=invalid"
	cfg.BindPassword = "fixture"
	_, err = NewLDAPProvider(cfg, zap.NewNop())
	require.NoError(t, err)
	cfg.SkipVerify = true
	_, err = NewLDAPProvider(cfg, zap.NewNop())
	require.ErrorContains(t, err, "certificate-verified")
}

func TestLDAPFallbackRoleCannotGrantElevatedAccess(t *testing.T) {
	cfg := LDAPConfig{Enabled: true, URL: "ldaps://directory.example.invalid", UserBaseDN: "dc=example,dc=invalid"}
	for _, role := range []string{"admin", "operator", "ciso", "investigator", "unknown"} {
		cfg.DefaultRole = role
		provider, err := NewLDAPProvider(cfg, zap.NewNop())
		require.ErrorContains(t, err, "ldap.default_role must be viewer")
		require.Nil(t, provider)
	}
	for _, role := range []string{"", "viewer", " Viewer "} {
		cfg.DefaultRole = role
		provider, err := NewLDAPProvider(cfg, zap.NewNop())
		require.NoError(t, err)
		require.Equal(t, "viewer", provider.cfg.DefaultRole)
	}
}

func TestLDAPImmutableIdentityCoordinates(t *testing.T) {
	config := LDAPConfig{Enabled: true, URL: "ldaps://directory.example.invalid", UserBaseDN: "dc=example,dc=invalid", DirectoryID: "corporate-directory"}
	p, err := NewLDAPProvider(config, zap.NewNop())
	require.NoError(t, err)
	entry := ldap.NewEntry("uid=alice,dc=example,dc=invalid", map[string][]string{"entryUUID": {"3c165d1a-d38c-4390-81aa-237e32f69c31"}})
	key, err := p.identityKey(entry)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(key, "ldap:v1:"))
	// Names/email are mutable locators and do not affect the durable key.
	renamed := ldap.NewEntry("uid=renamed,dc=example,dc=invalid", map[string][]string{"entryUUID": {"3C165D1A-D38C-4390-81AA-237E32F69C31"}, "mail": {"renamed@example.invalid"}})
	other, err := p.identityKey(renamed)
	require.NoError(t, err)
	require.Equal(t, key, other)
	config.DirectoryID = "different-directory"
	p2, err := NewLDAPProvider(config, zap.NewNop())
	require.NoError(t, err)
	other, err = p2.identityKey(entry)
	require.NoError(t, err)
	require.NotEqual(t, key, other)
	for _, values := range [][]string{nil, {""}, {"not-a-uuid"}, {"00000000-0000-0000-0000-000000000000"}, {"3c165d1a-d38c-4390-81aa-237e32f69c31", "3c165d1a-d38c-4390-81aa-237e32f69c31"}} {
		_, err = p.identityKey(ldap.NewEntry("uid=alice", map[string][]string{"entryUUID": values}))
		require.Error(t, err)
	}
	config.IdentityAttr = "objectGUID"
	ad, err := NewLDAPProvider(config, zap.NewNop())
	require.NoError(t, err)
	_, err = ad.identityKey(ldap.NewEntry("cn=alice", map[string][]string{"objectGUID": {string([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})}}))
	require.NoError(t, err)
	_, err = ad.identityKey(ldap.NewEntry("cn=alice", map[string][]string{"objectGUID": {"short"}}))
	require.Error(t, err)
	config.IdentityAttr = "mail"
	_, err = NewLDAPProvider(config, zap.NewNop())
	require.Error(t, err)
}
