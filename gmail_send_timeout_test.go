package gmail_send

// Tests for the time limits and connection cleanup added in v1.0.2.
//
// They reuse the fake implicit-TLS SMTP server from gmail_send_tls_test.go,
// scripted to go silent or to refuse a command at a chosen step. Each test
// shortens dialTimeout or sendTimeout so a stall costs a fraction of a second.
//
//   test                         server does                    expect
//   ---------------------------  -----------------------------  ------------------------------
//   HandshakeStallTimesOut       accepts TCP, never speaks TLS  dial fails at the shorter limit
//   SilentServerTimesOut         goes quiet at greeting, AUTH,  timeout error by sendTimeout,
//                                or after the message's "."     then the client closes the socket
//   RejectedCommandClosesConn    refuses MAIL or DATA           error returned, socket closed
//
// Under v1.0.1 the first two block GmailSend forever (the guard below fails
// them after 5s), and the last one leaves the socket open until the fake
// server gives up, which the tests report as a leak.

import (
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// callGuard is how long a test lets GmailSend run before calling it stuck.
// It is far above the shortened limits below and far below the defaults.
const callGuard = 5 * time.Second

// useTimeouts shortens the package's limits for one test, restoring the
// production values when it ends.
func useTimeouts(t *testing.T, dial, send time.Duration) {
	oldDial, oldSend := dialTimeout, sendTimeout
	dialTimeout, sendTimeout = dial, send
	t.Cleanup(func() { dialTimeout, sendTimeout = oldDial, oldSend })
}

// sendWithGuard runs GmailSend and returns how long it took and its error.
// A call still running after callGuard fails the test: that is the
// unbounded block these limits exist to prevent. The stuck goroutine is
// left behind; the test binary exits soon after.
func sendWithGuard(t *testing.T) (time.Duration, error) {
	t.Helper()
	start := time.Now()
	errCh := make(chan error, 1)
	go func() { errCh <- GmailSend(testConfig()) }()
	select {
	case err := <-errCh:
		return time.Since(start), err
	case <-time.After(callGuard):
		t.Fatalf("GmailSend still blocked after %v", callGuard)
		return 0, nil
	}
}

// isTimeoutText reports whether an error message is a deadline error. Read
// and write deadlines say "i/o timeout"; a TLS handshake cut off by the
// dialer's limits reports the context's "deadline exceeded". GmailSend wraps
// errors in serr, whose Error() is the underlying message.
func isTimeoutText(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded")
}

// requireClientClosed checks how the fake server's session ended. A read
// error such as io.EOF means the client closed the connection. A timeout
// means the server's own idle deadline ran out with the client's socket
// still open: the leak v1.0.2 fixes.
func requireClientClosed(t *testing.T, endErr error) {
	t.Helper()
	var ne net.Error
	switch {
	case endErr == nil:
		t.Error("server session ended without a read error; want the client to close the connection")
	case errors.As(endErr, &ne) && ne.Timeout():
		t.Errorf("client left the connection open until the server gave up: %v", endErr)
	}
}

// The dial must give up on a server that takes the TCP connection but never
// answers the TLS ClientHello. Either limit can be the one that fires: the
// dialer applies dialTimeout and the overall deadline, whichever is sooner.
func TestHandshakeStallTimesOut(t *testing.T) {
	cases := []struct {
		name       string
		dial, send time.Duration
	}{
		{"dialTimeout", 300 * time.Millisecond, time.Minute},
		{"sendTimeout", time.Minute, 300 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Plain TCP: it reads the ClientHello and never replies
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			var endErr error // written before done closes, read after
			go func() {
				defer close(done)
				defer ln.Close()
				conn, err := ln.Accept()
				if err != nil {
					endErr = err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(callGuard))
				buf := make([]byte, 4096)
				for {
					if _, err := conn.Read(buf); err != nil {
						endErr = err
						return
					}
				}
			}()

			useServer(t, ln.Addr().String(), nil)
			useTimeouts(t, tc.dial, tc.send)

			elapsed, err := sendWithGuard(t)
			if err == nil {
				t.Fatal("GmailSend succeeded against a server that never completed the handshake")
			}
			if !isTimeoutText(err) {
				t.Errorf("want a timeout error, got: %v", err)
			}
			// The builtin min needs go1.21; go.mod still says 1.12
			limit := tc.dial
			if tc.send < limit {
				limit = tc.send
			}
			if elapsed < limit {
				t.Errorf("returned after %v, before the %v limit; the error was not the timeout", elapsed, limit)
			}

			select {
			case <-done:
			case <-time.After(callGuard + time.Second):
				t.Fatal("fake server did not finish")
			}
			requireClientClosed(t, endErr)
		})
	}
}

// Once connected, one deadline covers the rest of the call. A server that
// goes quiet at any step must not hold GmailSend past sendTimeout, and the
// connection must be closed when it gives up.
func TestSilentServerTimesOut(t *testing.T) {
	const send = 300 * time.Millisecond
	cases := []struct {
		stallAt string
		where   string // the call left waiting, for the failure message
	}{
		{"GREETING", "smtp.NewClient"},
		{"AUTH", "Client.Auth"},
		{"DATAEND", "closing the DATA writer"},
	}
	for _, tc := range cases {
		t.Run(tc.stallAt, func(t *testing.T) {
			cert, leaf := newTestCert(t, []net.IP{net.ParseIP("127.0.0.1")}, nil)
			s := startFakeSMTPScript(t, cert, fakeScript{stallAt: tc.stallAt, idle: callGuard})
			useServer(t, s.addr, trustOnly(leaf))
			useTimeouts(t, time.Minute, send) // only the overall deadline can fire

			elapsed, err := sendWithGuard(t)
			if err == nil {
				t.Fatalf("GmailSend succeeded though the server went silent (in %s)", tc.where)
			}
			if !isTimeoutText(err) {
				t.Errorf("want a timeout error, got: %v", err)
			}
			if elapsed < send {
				t.Errorf("returned after %v, before the %v deadline; the error was not the timeout", elapsed, send)
			}

			s.wait(t)
			if s.handshakeErr != nil {
				t.Fatalf("handshake failed, so the stall was never reached: %v", s.handshakeErr)
			}
			requireClientClosed(t, s.endErr)
		})
	}
}

// A refused command must close the connection on the way out. MAIL and DATA
// are the failures that leaked under v1.0.1. (net/smtp itself closes the
// connection when the greeting or AUTH is refused, so those are not tested
// here.) The limits stay at their production values, so nothing but
// GmailSend's own Close can end the session before the server's idle limit.
func TestRejectedCommandClosesConn(t *testing.T) {
	cases := []struct {
		verb, reply string
	}{
		{"MAIL", "550 5.7.0 Mail from rejected"},
		{"DATA", "554 5.5.1 No valid recipients"},
	}
	for _, tc := range cases {
		t.Run(tc.verb, func(t *testing.T) {
			cert, leaf := newTestCert(t, []net.IP{net.ParseIP("127.0.0.1")}, nil)
			s := startFakeSMTPScript(t, cert, fakeScript{
				reject: map[string]string{tc.verb: tc.reply},
				idle:   3 * time.Second,
			})
			useServer(t, s.addr, trustOnly(leaf))

			_, err := sendWithGuard(t)
			if err == nil {
				t.Fatalf("GmailSend succeeded though the server refused %s", tc.verb)
			}
			// The server's reply text comes back in the error
			if code := strings.Fields(tc.reply)[0]; !strings.Contains(err.Error(), code) {
				t.Errorf("want the server's %s reply in the error, got: %v", code, err)
			}

			s.wait(t)
			requireClientClosed(t, s.endErr)
		})
	}
}

// trustOnly returns a pool holding just leaf, the fake server's self-signed
// certificate.
func trustOnly(leaf *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pool
}
