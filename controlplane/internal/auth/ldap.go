// Package auth — LDAP bind-on-login provider.
//
// Each login attempt opens a fresh connection to the configured LDAP
// server, binds with a service-account search DN, looks up the user's
// DN by email/uid, then re-binds as the user with the supplied password.
// On success the user's group memberships are read and mapped to Control
// One roles via GroupRoleMap.
//
// Supports Active Directory and OpenLDAP via simple bind. SASL/Kerberos
// is out of scope for v1.

package auth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// LDAPConfig is loaded from the controlplane YAML / env. URL takes the
// `ldap://` or `ldaps://` form. BindDN + BindPassword are the service
// account used to search for user DNs.
type LDAPConfig struct {
	Enabled           bool              `mapstructure:"enabled"`
	URL               string            `mapstructure:"url"`
	StartTLS          bool              `mapstructure:"start_tls"`
	SkipVerify        bool              `mapstructure:"skip_verify"`
	BindDN            string            `mapstructure:"bind_dn"`
	BindPassword      string            `mapstructure:"bind_password"`
	UserBaseDN        string            `mapstructure:"user_base_dn"`
	UserFilter        string            `mapstructure:"user_filter"`        // default: (|(mail=%s)(uid=%s))
	EligibilityFilter string            `mapstructure:"eligibility_filter"` // directory-owned active-account predicate
	GroupBaseDN       string            `mapstructure:"group_base_dn"`
	GroupFilter       string            `mapstructure:"group_filter"`   // default: (member=%s)
	GroupAttr         string            `mapstructure:"group_attr"`     // default: cn
	EmailAttr         string            `mapstructure:"email_attr"`     // default: mail
	NameAttr          string            `mapstructure:"name_attr"`      // default: displayName
	IdentityAttr      string            `mapstructure:"identity_attr"`  // entryUUID (OpenLDAP) or objectGUID (AD)
	DirectoryID       string            `mapstructure:"directory_id"`   // stable directory scope; defaults to URL + base DN
	GroupRoleMap      map[string]string `mapstructure:"group_role_map"` // ldap_group_name -> control_one_role
	DefaultRole       string            `mapstructure:"default_role"`   // when no group matches; default "viewer"
	Timeout           time.Duration     `mapstructure:"timeout"`
}

// LDAPProvider authenticates users against an LDAP directory. Stateless +
// safe to share across goroutines.
type LDAPProvider struct {
	cfg LDAPConfig
	log *zap.Logger
}

// NewLDAPProvider constructs the provider. Returns nil + nil when LDAP is
// disabled in config — the caller treats nil as "no LDAP path".
func NewLDAPProvider(cfg LDAPConfig, log *zap.Logger) (*LDAPProvider, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.URL == "" {
		return nil, errors.New("ldap.url required when enabled")
	}
	if cfg.UserBaseDN == "" {
		return nil, errors.New("ldap.user_base_dn required")
	}
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(|(mail=%s)(uid=%s)(sAMAccountName=%s))"
	}
	cfg.EligibilityFilter = strings.TrimSpace(cfg.EligibilityFilter)
	if cfg.EligibilityFilter != "" {
		if _, err := ldap.CompileFilter(cfg.EligibilityFilter); err != nil {
			return nil, errors.New("ldap.eligibility_filter must be a valid LDAP filter")
		}
		endpoint, err := url.Parse(cfg.URL)
		if err != nil || cfg.SkipVerify || (endpoint.Scheme != "ldaps" && !(endpoint.Scheme == "ldap" && cfg.StartTLS)) {
			return nil, errors.New("ldap.eligibility_filter requires certificate-verified LDAPS or StartTLS")
		}
		if strings.TrimSpace(cfg.BindDN) == "" || cfg.BindPassword == "" {
			return nil, errors.New("ldap.eligibility_filter requires a directory service identity")
		}
	}
	if cfg.GroupFilter == "" {
		cfg.GroupFilter = "(member=%s)"
	}
	if cfg.GroupAttr == "" {
		cfg.GroupAttr = "cn"
	}
	if cfg.EmailAttr == "" {
		cfg.EmailAttr = "mail"
	}
	if cfg.NameAttr == "" {
		cfg.NameAttr = "displayName"
	}
	if cfg.IdentityAttr == "" {
		cfg.IdentityAttr = "entryUUID"
	}
	if !strings.EqualFold(cfg.IdentityAttr, "entryUUID") && !strings.EqualFold(cfg.IdentityAttr, "objectGUID") {
		return nil, errors.New("ldap.identity_attr must be entryUUID or objectGUID")
	}
	if cfg.DirectoryID == "" {
		cfg.DirectoryID = cfg.URL + "\x00" + cfg.UserBaseDN
	}
	cfg.DefaultRole = strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "viewer"
	}
	if cfg.DefaultRole != "viewer" {
		return nil, errors.New("ldap.default_role must be viewer; assign elevated roles through explicit group mappings")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &LDAPProvider{cfg: cfg, log: log.Named("ldap")}, nil
}

// LDAPUser is the result of a successful authentication. Email + DN are
// always populated; Groups is the raw set the directory returned, Roles is
// the post-mapping set used by RBAC.
type LDAPUser struct {
	IdentityKey string
	DN          string
	Email       string
	DisplayName string
	Groups      []string
	Roles       []string
}

// Authenticate runs the full bind-on-login flow:
//  1. service-bind with BindDN/BindPassword
//  2. search UserBaseDN for the supplied login (email or uid)
//  3. re-bind as the user's DN with supplied password
//  4. search GroupBaseDN for memberships
//  5. map groups → Control One roles via GroupRoleMap
func (p *LDAPProvider) Authenticate(ctx context.Context, login, password string) (*LDAPUser, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	if password == "" {
		return nil, errors.New("password required")
	}
	conn, release, err := p.dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("ldap dial: %w", err)
	}
	defer release()
	conn.SetTimeout(p.cfg.Timeout)

	if p.cfg.BindDN != "" {
		if err := conn.Bind(p.cfg.BindDN, p.cfg.BindPassword); err != nil {
			return nil, fmt.Errorf("ldap service bind: %w", err)
		}
	}

	// Find the user by login. Substitute %s in UserFilter for each %s slot.
	filter := substituteAll(p.cfg.UserFilter, ldap.EscapeFilter(login))
	res, err := conn.Search(ldap.NewSearchRequest(
		p.cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(p.cfg.Timeout/time.Second), false,
		filter,
		[]string{"dn", p.cfg.EmailAttr, p.cfg.NameAttr, p.cfg.IdentityAttr},
		nil,
	))
	if err != nil {
		return nil, fmt.Errorf("ldap user search: %w", err)
	}
	if len(res.Referrals) != 0 {
		return nil, errors.New("ldap: incomplete user search")
	}
	if len(res.Entries) == 0 {
		return nil, ErrLDAPUnknownUser
	}
	if len(res.Entries) > 1 {
		// Ambiguous match — refuse rather than guess.
		return nil, errors.New("ldap: multiple entries match login")
	}
	entry := res.Entries[0]
	identity, err := p.identityKey(entry)
	if err != nil {
		return nil, err
	}
	if err := p.checkEligibility(conn, entry.DN, identity); err != nil {
		return nil, err
	}

	// Re-bind as the user's DN. This is the actual password verification.
	if err := conn.Bind(entry.DN, password); err != nil {
		// Generic error — caller maps to 401 + audit log records the
		// distinction internally.
		return nil, ErrLDAPInvalidCredentials
	}

	user := &LDAPUser{
		IdentityKey: identity,
		DN:          entry.DN,
		Email:       entry.GetAttributeValue(p.cfg.EmailAttr),
		DisplayName: entry.GetAttributeValue(p.cfg.NameAttr),
	}
	if strings.TrimSpace(user.Email) == "" {
		return nil, errors.New("ldap: directory email required")
	}

	// Group lookup. Optional: when GroupBaseDN is empty we just attach
	// the default role.
	if p.cfg.GroupBaseDN != "" {
		// Authentication has succeeded as the user. Search groups using the
		// configured service identity when available, so directory ACLs do not
		// require every user to enumerate membership themselves.
		if p.cfg.BindDN != "" {
			if err := conn.Bind(p.cfg.BindDN, p.cfg.BindPassword); err != nil {
				return nil, fmt.Errorf("ldap service rebind for group search: %w", err)
			}
		}
		groupFilter := substituteAll(p.cfg.GroupFilter, ldap.EscapeFilter(entry.DN))
		gres, err := conn.Search(ldap.NewSearchRequest(
			p.cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, int(p.cfg.Timeout/time.Second), false,
			groupFilter,
			[]string{p.cfg.GroupAttr},
			nil,
		))
		if err != nil {
			return nil, fmt.Errorf("ldap group search: %w", err)
		}
		if len(gres.Referrals) != 0 {
			return nil, errors.New("ldap: incomplete group search")
		}
		for _, g := range gres.Entries {
			name := g.GetAttributeValue(p.cfg.GroupAttr)
			if name != "" {
				user.Groups = append(user.Groups, name)
			}
		}
	}

	user.Roles = p.mapGroupsToRoles(user.Groups)
	if len(user.Roles) == 0 {
		user.Roles = []string{p.cfg.DefaultRole}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return user, nil
}

func (p *LDAPProvider) mapGroupsToRoles(groups []string) []string {
	if len(p.cfg.GroupRoleMap) == 0 || len(groups) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		// Case-insensitive match — AD groups often differ in case.
		for k, v := range p.cfg.GroupRoleMap {
			if strings.EqualFold(k, g) {
				if _, ok := seen[v]; !ok {
					out = append(out, v)
					seen[v] = struct{}{}
				}
			}
		}
	}
	return out
}

// One request deadline covers dial, TLS, binds and both searches. Per-message
// LDAP timeouts alone restart at every step and do not honor cancellation.
func (p *LDAPProvider) dial(ctx context.Context) (*ldap.Conn, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	u, err := url.Parse(p.cfg.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Hostname() == "" {
		return nil, nil, errors.New("ldap: invalid directory URL")
	}
	port := u.Port()
	if port == "" {
		port = "389"
		if u.Scheme == "ldaps" {
			port = "636"
		}
	}
	raw, err := (&net.Dialer{Timeout: p.cfg.Timeout}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
	}
	// Close the underlying socket, including while StartTLS holds LDAP locks.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	tlsCfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: p.cfg.SkipVerify}
	var transport net.Conn = raw
	if u.Scheme == "ldaps" {
		secured := tls.Client(raw, tlsCfg)
		if err := secured.HandshakeContext(ctx); err != nil {
			stop()
			_ = raw.Close()
			return nil, nil, err
		}
		transport = secured
	}
	conn := ldap.NewConn(transport, u.Scheme == "ldaps")
	conn.Start()
	conn.SetTimeout(p.cfg.Timeout)
	release := func() { stop(); _ = raw.Close(); _ = conn.Close() }
	if p.cfg.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			release()
			return nil, nil, fmt.Errorf("starttls: %w", err)
		}
	}
	return conn, release, nil
}

// substituteAll replaces every %s in a filter template with the same
// value. ldap.EscapeFilter has already been applied.
func substituteAll(template, value string) string {
	out := template
	for strings.Contains(out, "%s") {
		out = strings.Replace(out, "%s", value, 1)
	}
	return out
}

// Check the uniquely located account separately. Filtering the locator itself
// could hide another entry with the same locator and make an ambiguity seem safe.
func (p *LDAPProvider) checkEligibility(conn *ldap.Conn, dn, identity string) error {
	if p.cfg.EligibilityFilter == "" {
		return nil
	}
	result, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		int(p.cfg.Timeout/time.Second), false, p.cfg.EligibilityFilter, []string{p.cfg.IdentityAttr}, nil))
	if err != nil || len(result.Referrals) != 0 || len(result.Entries) != 1 {
		return errors.New("LDAP account eligibility could not be verified")
	}
	key, err := p.identityKey(result.Entries[0])
	if err != nil || key != identity {
		return errors.New("LDAP account eligibility identity changed")
	}
	return nil
}

// Sentinel errors. Caller maps both to HTTP 401.
var (
	ErrLDAPUnknownUser        = errors.New("ldap: unknown user")
	ErrLDAPInvalidCredentials = errors.New("ldap: invalid credentials")
)

// ReadSessionRoles rechecks a signed-in account using the directory's service
// identity. It never relies on stored user passwords and fails closed if the
// service identity, user or group search is unavailable or ambiguous.
func (p *LDAPProvider) ReadSessionRoles(ctx context.Context, email string) ([]string, error) {
	user, err := p.ReadSessionIdentity(ctx, email)
	if err != nil {
		return nil, err
	}
	return user.Roles, nil
}

// ReadSessionIdentity returns current membership together with the immutable
// directory-scoped identity. Email and DN are locators, never account keys.
func (p *LDAPProvider) ReadSessionIdentity(ctx context.Context, email string) (*LDAPUser, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	email = strings.TrimSpace(email)
	if email == "" || p.cfg.BindDN == "" || p.cfg.BindPassword == "" {
		return nil, errors.New("LDAP session verification requires a service identity and account email")
	}
	conn, release, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	conn.SetTimeout(p.cfg.Timeout)
	if err = conn.Bind(p.cfg.BindDN, p.cfg.BindPassword); err != nil {
		return nil, fmt.Errorf("LDAP session service bind: %w", err)
	}
	filter := substituteAll(p.cfg.UserFilter, ldap.EscapeFilter(email))
	result, err := conn.Search(ldap.NewSearchRequest(p.cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(p.cfg.Timeout/time.Second), false, filter, []string{p.cfg.EmailAttr, p.cfg.IdentityAttr}, nil))
	if err != nil {
		return nil, fmt.Errorf("LDAP session user search: %w", err)
	}
	if len(result.Referrals) != 0 {
		return nil, errors.New("LDAP session user search incomplete")
	}
	if len(result.Entries) != 1 || !strings.EqualFold(strings.TrimSpace(result.Entries[0].GetAttributeValue(p.cfg.EmailAttr)), email) {
		return nil, errors.New("LDAP session identity unavailable or ambiguous")
	}
	identity, err := p.identityKey(result.Entries[0])
	if err != nil {
		return nil, err
	}
	dn := result.Entries[0].DN
	if err := p.checkEligibility(conn, dn, identity); err != nil {
		return nil, err
	}
	var groups []string
	if p.cfg.GroupBaseDN != "" {
		filter = substituteAll(p.cfg.GroupFilter, ldap.EscapeFilter(result.Entries[0].DN))
		result, err = conn.Search(ldap.NewSearchRequest(p.cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(p.cfg.Timeout/time.Second), false, filter, []string{p.cfg.GroupAttr}, nil))
		if err != nil {
			return nil, fmt.Errorf("LDAP session group search: %w", err)
		}
		if len(result.Referrals) != 0 {
			return nil, errors.New("LDAP session group search incomplete")
		}
		for _, entry := range result.Entries {
			if group := entry.GetAttributeValue(p.cfg.GroupAttr); group != "" {
				groups = append(groups, group)
			}
		}
	}
	roles := p.mapGroupsToRoles(groups)
	if len(roles) == 0 {
		roles = []string{p.cfg.DefaultRole}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &LDAPUser{DN: dn, IdentityKey: identity, Email: email, Roles: roles}, nil
}

func (p *LDAPProvider) identityKey(entry *ldap.Entry) (string, error) {
	values := entry.GetRawAttributeValues(p.cfg.IdentityAttr)
	if len(values) != 1 {
		return "", errors.New("ldap: one immutable identity value required")
	}
	var subject string
	if strings.EqualFold(p.cfg.IdentityAttr, "entryUUID") {
		id, err := uuid.Parse(string(values[0]))
		if err != nil || id == uuid.Nil {
			return "", errors.New("ldap: invalid entryUUID")
		}
		subject = id.String()
	} else {
		if len(values[0]) != 16 || string(values[0]) == string(make([]byte, 16)) {
			return "", errors.New("ldap: invalid objectGUID")
		}
		subject = hex.EncodeToString(values[0])
	}
	coordinates, _ := json.Marshal([]string{p.cfg.DirectoryID, strings.ToLower(p.cfg.IdentityAttr), subject})
	digest := sha256.Sum256(coordinates)
	return "ldap:v1:" + hex.EncodeToString(digest[:]), nil
}
