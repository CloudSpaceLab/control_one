package auth

import (
	"context"
	"net"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// Stall real sockets rather than replacing LDAP calls with a successful mock.
// Every path must return no identity and close its socket on cancellation.
func TestLDAPRequestDeadline(t *testing.T) {
	for _, scheme := range []string{"ldap", "ldaps", "starttls"} {
		for _, operation := range []string{"login", "session"} {
			for _, cause := range []string{"request cancelled", "caller deadline", "configured deadline"} {
				t.Run(scheme+"/"+operation+"/"+cause, func(t *testing.T) {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					require.NoError(t, err)
					defer listener.Close()
					accepted := make(chan struct{})
					closed := make(chan struct{})
					go func() {
						defer close(closed)
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
						close(accepted)
						buf := make([]byte, 4096)
						for {
							if _, err := conn.Read(buf); err != nil {
								return
							}
						}
					}()
					protocol := scheme
					if scheme == "starttls" {
						protocol = "ldap"
					}
					limit := 2 * time.Second
					if cause == "configured deadline" {
						limit = 100 * time.Millisecond
					}
					p, err := NewLDAPProvider(LDAPConfig{Enabled: true, URL: protocol + "://" + listener.Addr().String(), StartTLS: scheme == "starttls", BindDN: "cn=fixture", BindPassword: "fixture-only", UserBaseDN: "dc=example,dc=invalid", Timeout: limit}, zap.NewNop())
					require.NoError(t, err)
					ctx, cancel := context.WithCancel(context.Background())
					if cause == "caller deadline" {
						cancel()
						ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
					}
					defer cancel()
					if cause == "request cancelled" {
						go func() {
							select {
							case <-accepted:
								cancel()
							case <-ctx.Done():
							}
						}()
					}
					started := time.Now()
					var identity *LDAPUser
					if operation == "login" {
						identity, err = p.Authenticate(ctx, "person@example.invalid", "fixture-only")
					} else {
						identity, err = p.ReadSessionIdentity(ctx, "person@example.invalid")
					}
					require.Error(t, err)
					require.Nil(t, identity)
					require.Less(t, time.Since(started), time.Second, "must honor total/caller deadline rather than per-step timeout")
					select {
					case <-closed:
					case <-time.After(time.Second):
						t.Fatal("LDAP connection was not released")
					}
				})
			}
		}
	}
}

func TestLDAPCancelledRequestDoesNotDial(t *testing.T) {
	p, err := NewLDAPProvider(LDAPConfig{Enabled: true, URL: "ldap://invalid-directory.invalid", UserBaseDN: "dc=example", BindDN: "cn=fixture", BindPassword: "fixture-only"}, zap.NewNop())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	identity, err := p.Authenticate(ctx, "person@example.invalid", "fixture-only")
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, identity)
	identity, err = p.ReadSessionIdentity(ctx, "person@example.invalid")
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, identity)
}

func TestLDAPDeadlineDoesNotRestartAtEachMessage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		for step := 0; step < 2; step++ {
			packet, err := ber.ReadPacket(conn)
			if err != nil {
				return
			}
			// Each reply is individually quicker than the configured deadline,
			// but together they exceed the single authentication budget.
			time.Sleep(180 * time.Millisecond)
			message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "message")
			message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, packet.Children[0].Value.(int64), "id"))
			tag := ber.Tag(1)
			if step == 1 {
				tag = 5
			}
			result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
			result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "success"))
			result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
			result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
			message.AppendChild(result)
			if _, err := conn.Write(message.Bytes()); err != nil {
				return
			}
		}
	}()
	p, err := NewLDAPProvider(LDAPConfig{Enabled: true, URL: "ldap://" + listener.Addr().String(), UserBaseDN: "dc=example", BindDN: "cn=fixture", BindPassword: "fixture-only", Timeout: 300 * time.Millisecond}, zap.NewNop())
	require.NoError(t, err)
	identity, err := p.Authenticate(context.Background(), "person@example.invalid", "fixture-only")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrLDAPUnknownUser, "second response must not be accepted after the total deadline")
	require.Nil(t, identity)
	<-done
}
