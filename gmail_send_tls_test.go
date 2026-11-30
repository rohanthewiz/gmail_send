package gmail_send

// Tests for server certificate verification.
//
// Each test points GmailSend at a fake SMTP server on 127.0.0.1 that, like
// Gmail's port 465, speaks TLS from the first byte. No network or Gmail
// account is needed. The fake serves a self-signed certificate made per test;
// whether GmailSend trusts it is controlled by the package's rootCAs var.
//
//   test                         cert names     trusted?   expect
//   ---------------------------  -------------  ---------  ------------------------
//   UntrustedCertificateRefused  127.0.0.1      no         dial fails, no AUTH sent
//   WrongHostnameRefused         other.example  yes        dial fails, no AUTH sent
//   TrustedCertificateSends      127.0.0.1      yes        full send reaches server
//
// The first two would both have passed the handshake under v1.0.0's
// InsecureSkipVerify, handing the app password to the fake server.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// newTestCert makes a self-signed server certificate valid for the given IPs
// and DNS names. It is its own CA, so adding it to a pool makes it trusted.
func newTestCert(t *testing.T, ips []net.IP, dnsNames []string) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gmail_send test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           ips,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// fakeSMTP accepts one connection and records what the client sent. Its
// fields are written only by the serving goroutine, and read by the test
// only after done is closed, so no lock is needed.
type fakeSMTP struct {
	addr         string
	done         chan struct{}
	script       fakeScript // read-only once serving starts
	handshakeErr error      // set when the TLS handshake failed
	auth         string     // the AUTH command line, "" if none arrived
	rcpts        []string   // RCPT command lines, in order
	data         string     // message text between DATA and the closing "."
	endErr       error      // the read error that ended the session; nil after QUIT
}

// fakeScript bends the fake server's otherwise successful exchange, for the
// timeout, connection cleanup and rejection tests (gmail_send_timeout_test.go,
// gmail_send_reject_test.go). The zero value plays the normal exchange.
type fakeScript struct {
	// stallAt names the point where the server goes silent: it stops
	// replying but keeps reading, so the client is left waiting on an open
	// connection. "GREETING" stalls before the 220, "DATAEND" after the
	// message's closing ".", and any other value after reading that verb.
	stallAt string
	// reject maps a verb to the reply sent in place of the normal one.
	// "DATAEND", as in stallAt, is the reply to the message's closing ".":
	// the server takes the whole message and then refuses it, the way Gmail
	// reports a message it will not deliver (size, policy, spam).
	reject map[string]string
	// idle is how long the server waits on the client before giving up;
	// 0 means 10s. A session that ends at this deadline, rather than at a
	// read error the client caused, shows the client left its socket open.
	idle time.Duration
}

func startFakeSMTP(t *testing.T, cert tls.Certificate) *fakeSMTP {
	t.Helper()
	return startFakeSMTPScript(t, cert, fakeScript{})
}

func startFakeSMTPScript(t *testing.T, cert tls.Certificate, script fakeScript) *fakeSMTP {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSMTP{addr: ln.Addr().String(), done: make(chan struct{}), script: script}

	go func() {
		defer close(s.done)
		defer ln.Close()

		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// A stuck client must fail the test, not hang it
		idle := s.script.idle
		if idle == 0 {
			idle = 10 * time.Second
		}
		_ = conn.SetDeadline(time.Now().Add(idle))

		// Handshake explicitly so a client that rejects the certificate is
		// recorded here, before any SMTP traffic could happen.
		if err := conn.(*tls.Conn).Handshake(); err != nil {
			s.handshakeErr = err
			return
		}
		s.serve(conn)
	}()

	return s
}

// serve plays the server side of the exchange net/smtp's client drives:
// greeting, EHLO, AUTH PLAIN, MAIL, RCPT..., DATA, QUIT.
func (s *fakeSMTP) serve(conn net.Conn) {
	r := bufio.NewReader(conn)
	reply := func(line string) { fmt.Fprintf(conn, "%s\r\n", line) }

	if s.script.stallAt == "GREETING" {
		s.drain(r)
		return
	}
	reply("220 fake.test ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			s.endErr = err
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])

		if verb == s.script.stallAt {
			s.drain(r)
			return
		}
		if rej, ok := s.script.reject[verb]; ok {
			reply(rej)
			continue
		}

		switch verb {
		case "EHLO":
			// AUTH must be advertised or net/smtp refuses to authenticate
			reply("250-fake.test")
			reply("250 AUTH PLAIN")
		case "AUTH":
			s.auth = line
			reply("235 2.7.0 Accepted")
		case "MAIL":
			reply("250 OK")
		case "RCPT":
			s.rcpts = append(s.rcpts, line)
			reply("250 OK")
		case "DATA":
			reply("354 Go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					s.endErr = err
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.data = b.String()
			if s.script.stallAt == "DATAEND" {
				s.drain(r)
				return
			}
			// The session goes on after a refusal, so a client that
			// ignores it can still QUIT cleanly
			if rej, ok := s.script.reject["DATAEND"]; ok {
				reply(rej)
				continue
			}
			reply("250 OK queued")
		case "QUIT":
			reply("221 Bye")
			return
		default:
			reply("502 Command not implemented")
		}
	}
}

// drain is the silent server: it reads and discards whatever the client
// sends, never replying, until the connection ends. How it ended is kept in
// endErr: a timeout means the client never closed its side.
func (s *fakeSMTP) drain(r *bufio.Reader) {
	for {
		if _, err := r.ReadString('\n'); err != nil {
			s.endErr = err
			return
		}
	}
}

// wait blocks until the fake server's goroutine is done with its connection.
func (s *fakeSMTP) wait(t *testing.T) {
	t.Helper()
	select {
	case <-s.done:
	case <-time.After(15 * time.Second):
		t.Fatal("fake SMTP server did not finish")
	}
}

// useServer points GmailSend at addr and trusts only pool (nil means the
// system roots), restoring the production values when the test ends.
func useServer(t *testing.T, addr string, pool *x509.CertPool) {
	oldServer, oldRoots := smtpServer, rootCAs
	smtpServer, rootCAs = addr, pool
	t.Cleanup(func() { smtpServer, rootCAs = oldServer, oldRoots })
}

func testConfig() GSMTPConfig {
	return GSMTPConfig{
		AccountEmail: "account@example.com",
		Word:         "app-password",
		FromName:     "Sender",
		Subject:      "Hello",
		ToAddrs:      []string{"to@example.com"},
		BCCs:         []string{"bcc@example.com"},
		Body:         "<p>Body</p>",
	}
}

// requireRefusedBeforeAuth checks that GmailSend failed on the certificate
// and that the fake server never got as far as receiving credentials.
func requireRefusedBeforeAuth(t *testing.T, s *fakeSMTP, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("GmailSend succeeded against a server whose certificate should be refused")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("want a certificate error, got: %v", err)
	}
	s.wait(t)
	if s.handshakeErr == nil {
		t.Error("server saw a completed TLS handshake; the client should have aborted it")
	}
	if s.auth != "" {
		t.Errorf("credentials reached the server: %q", s.auth)
	}
}

func TestUntrustedCertificateRefused(t *testing.T) {
	cert, _ := newTestCert(t, []net.IP{net.ParseIP("127.0.0.1")}, nil)
	s := startFakeSMTP(t, cert)
	useServer(t, s.addr, nil) // system roots only: the self-signed cert is unknown

	err := GmailSend(testConfig())
	requireRefusedBeforeAuth(t, s, err)
}

func TestWrongHostnameRefused(t *testing.T) {
	// Trusted, but issued for another name: proves ServerName is checked
	cert, leaf := newTestCert(t, nil, []string{"other.example"})
	s := startFakeSMTP(t, cert)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	useServer(t, s.addr, pool)

	err := GmailSend(testConfig())
	requireRefusedBeforeAuth(t, s, err)
}

func TestTrustedCertificateSends(t *testing.T) {
	cert, leaf := newTestCert(t, []net.IP{net.ParseIP("127.0.0.1")}, nil)
	s := startFakeSMTP(t, cert)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	useServer(t, s.addr, pool)

	cfg := testConfig()
	if err := GmailSend(cfg); err != nil {
		t.Fatalf("GmailSend: %v", err)
	}
	s.wait(t)

	// AUTH PLAIN carries base64("\x00" + user + "\x00" + password)
	const authPrefix = "AUTH PLAIN "
	if !strings.HasPrefix(s.auth, authPrefix) {
		t.Fatalf("want an AUTH PLAIN command, got %q", s.auth)
	}
	creds, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s.auth, authPrefix))
	if err != nil {
		t.Fatal(err)
	}
	if want := "\x00" + cfg.AccountEmail + "\x00" + cfg.Word; string(creds) != want {
		t.Errorf("credentials = %q, want %q", creds, want)
	}

	if got := strings.Join(s.rcpts, "|"); got != "RCPT TO:<bcc@example.com>|RCPT TO:<to@example.com>" {
		t.Errorf("recipients = %q", got)
	}
	if !strings.Contains(s.data, "Subject: Hello\r\n") {
		t.Errorf("message lacks the subject header:\n%s", s.data)
	}
	if !strings.Contains(s.data, base64.StdEncoding.EncodeToString([]byte(cfg.Body))) {
		t.Errorf("message lacks the base64 body:\n%s", s.data)
	}
}
