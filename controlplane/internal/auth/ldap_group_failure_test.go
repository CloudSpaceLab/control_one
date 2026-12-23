package auth

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// An actual loopback LDAP exchange: bind, user search, user bind and group
// search. This tests the provider's behavior when that final search is denied.
func TestLDAPGroupSearchFailureRejectsAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name            string
		groupCode       int64
		rebindCode      int64
		wantMessage     string
		referral        bool
		eligibilityCode int64
		eligibility     bool
	}{
		{name: "group denied", groupCode: 50, wantMessage: "ldap group search"},
		{name: "service rebind denied", rebindCode: 49, wantMessage: "ldap service rebind"},
		{name: "successful empty groups use viewer"},
		{name: "incomplete groups do not grant fallback", referral: true, wantMessage: "incomplete group search"},
		{name: "account fails positive eligibility predicate", eligibility: true, wantMessage: "account eligibility could not be verified"},
		{name: "eligibility unreadable", eligibility: true, eligibilityCode: 50, wantMessage: "account eligibility could not be verified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, e := listener.Accept()
				if e != nil {
					done <- e
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				for step := 0; step < 5; step++ {
					packet, e := ber.ReadPacket(conn)
					if e != nil {
						done <- e
						return
					}
					id := packet.Children[0].Value.(int64)
					if step == 2 && tc.eligibility {
						if packet.Children[1].Tag != 3 || packet.Children[1].Children[0].Value != "uid=reviewer,dc=example,dc=invalid" {
							done <- fmt.Errorf("expected eligibility search against uniquely located entry")
							return
						}
						msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
						msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
						result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 5, nil, "search done")
						result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, tc.eligibilityCode, "result"))
						result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
						result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
						msg.AppendChild(result)
						_, e = conn.Write(msg.Bytes())
						done <- e
						return
					}
					if step == 0 || step == 2 || step == 3 {
						expected := "cn=service,dc=example,dc=invalid"
						if step == 2 {
							expected = "uid=reviewer,dc=example,dc=invalid"
						}
						if packet.Children[1].Tag != 0 || packet.Children[1].Children[1].Value != expected {
							done <- fmt.Errorf("unexpected bind identity at step %d", step)
							return
						}
					} else if packet.Children[1].Tag != 3 {
						done <- fmt.Errorf("expected search at step %d", step)
						return
					}
					if step == 1 {
						msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
						msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
						entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "entry")
						entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=reviewer,dc=example,dc=invalid", "dn"))
						attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
						for _, pair := range [][2]string{{"mail", "reviewer@example.invalid"}, {"displayName", "Reviewer"}, {"entryUUID", "3c165d1a-d38c-4390-81aa-237e32f69c31"}} {
							attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attribute")
							attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, pair[0], "name"))
							values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
							values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, pair[1], "value"))
							attr.AppendChild(values)
							attrs.AppendChild(attr)
						}
						entry.AppendChild(attrs)
						msg.AppendChild(entry)
						if _, e = conn.Write(msg.Bytes()); e != nil {
							done <- e
							return
						}
					}
					if step == 4 && tc.referral {
						message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
						message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
						reference := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "search reference")
						reference.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://other.example.invalid", "reference"))
						message.AppendChild(reference)
						if _, e = conn.Write(message.Bytes()); e != nil {
							done <- e
							return
						}
					}
					responseTag := ber.Tag(1)
					if step == 1 || step == 4 {
						responseTag = 5
					}
					result := int64(0)
					if step == 3 {
						result = tc.rebindCode
					}
					if step == 4 {
						result = tc.groupCode
					}
					msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
					msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
					response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, responseTag, nil, "response")
					response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, result, "result"))
					response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
					response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
					msg.AppendChild(response)
					if _, e = conn.Write(msg.Bytes()); e != nil {
						done <- e
						return
					}
					if step == 3 && tc.rebindCode != 0 {
						done <- nil
						return
					}
				}
				done <- nil
			}()
			cfg := LDAPConfig{Enabled: true, URL: "ldap://" + listener.Addr().String(), BindDN: "cn=service,dc=example,dc=invalid", BindPassword: "fixture", UserBaseDN: "dc=example,dc=invalid", GroupBaseDN: "dc=example,dc=invalid", DefaultRole: "viewer"}
			provider, err := NewLDAPProvider(cfg, zap.NewNop())
			require.NoError(t, err)
			if tc.eligibility {
				// The loopback protocol fixture has no TLS server and only
				// exercises the eligibility response handling.
				provider.cfg.EligibilityFilter = "(employeeType=active)"
			}
			user, err := provider.Authenticate(context.Background(), "reviewer@example.invalid", "fixture")
			if tc.wantMessage != "" {
				require.ErrorContains(t, err, tc.wantMessage)
				require.Nil(t, user)
			} else {
				require.NoError(t, err)
				require.Equal(t, []string{"viewer"}, user.Roles)
			}
			require.NoError(t, <-done)
		})
	}
}
