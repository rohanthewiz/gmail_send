package gmail_send

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/rohanthewiz/serr"
)

// smtpServer is Gmail's SMTP submission endpoint. 465 is the TLS only port
// (TLS from the first byte, no STARTTLS upgrade).
// It is a var, not a const, only so tests can aim GmailSend at a local fake
// server; nothing outside this package can change it.
var smtpServer = "smtp.gmail.com:465"

// rootCAs, when non-nil, replaces the system root certificates used to verify
// the server. It stays nil in normal use, so Gmail's certificate is checked
// against the OS trust store. Tests set it so a throwaway test certificate
// can be trusted without turning verification off.
var rootCAs *x509.CertPool

// Time limits on one GmailSend call. Before v1.0.2 there were none: a Gmail
// connection that stalled (a dropped route, a half open socket, a server that
// stops answering) blocked the caller forever, and the socket stayed open.
//
//	call start                                     start+sendTimeout
//	|---- dial + TLS handshake ----|                               |
//	|<--- at most dialTimeout ---->|                               |
//	|<-------- greeting, EHLO, AUTH, MAIL, RCPT, DATA, QUIT ------>|
//	                         every read and write fails once the
//	                         deadline passes, and GmailSend returns
//
// dialTimeout bounds the TCP connect and the TLS handshake together.
// sendTimeout is one deadline for the whole call, dial included, rather than a
// timeout per command, so the worst case wait is a known number however many
// recipients there are. Both are generous: they exist to end a stall, not to
// fail a slow but working send. The messages sent are small HTML bodies,
// which Gmail normally accepts in a second or two.
//
// Like smtpServer, they are vars only so tests can shorten them.
var (
	dialTimeout = 30 * time.Second
	sendTimeout = 2 * time.Minute
)

// Send HTML email via your Gmail account
// From Address will always be the Gmail Account email
func GmailSend(cfg GSMTPConfig) (err error) {
	servername := smtpServer
	rpl := strings.NewReplacer("\r\n", "", "\r", "", "\n", "", "%0a", "", "%0d", "")

	host, _, _ := net.SplitHostPort(servername)

	// Fixed once, before the dial, so the dial and every SMTP command after it
	// share the same end point.
	deadline := time.Now().Add(sendTimeout)

	// The server certificate is verified: it must chain to a trusted root and
	// be issued for host. v1.0.0 set InsecureSkipVerify here, which accepted
	// any certificate, so anyone on the network path could pose as Gmail and
	// read the app password sent by AUTH PLAIN below, along with every message.
	// Go's client defaults (TLS 1.2 minimum, modern cipher suites) apply.
	tlsconfig := &tls.Config{
		ServerName: host,
		RootCAs:    rootCAs, // nil means the system roots
	}

	// Here is the key, you need to call tls.Dial instead of smtp.Dial
	// for smtp servers running on 465 that require a TLS connection
	// from the very beginning (no starttls)
	//
	// DialWithDialer applies the dialer's limits to the TCP connect and the TLS
	// handshake as a whole. The dialer stops at whichever comes first:
	// Timeout from now, or Deadline (the overall deadline).
	// (DialWithDialer, not the newer tls.Dialer, keeps this building with the
	// old Go versions go.mod still allows.)
	dialer := &net.Dialer{Timeout: dialTimeout, Deadline: deadline}
	conn, err := tls.DialWithDialer(dialer, "tcp", servername, tlsconfig)
	if err != nil {
		return serr.Wrap(err, "Error dialing mail server", "mailServer", servername)
	}

	// Close the connection on every return. Before v1.0.2 most errors after
	// the dial (from Mail, Data, Write or Quit, or an Auth that failed on I/O
	// rather than a refusal) returned with the socket still open. net/smtp
	// closes it itself only for a refused greeting or AUTH. On the success
	// path Quit has already closed it, and this second Close just returns an
	// error that is ignored.
	defer conn.Close()

	// The dialer's limits stop applying once the handshake is done. This
	// deadline covers everything the SMTP client reads and writes from here
	// on: once it passes, the blocked read or write fails with a timeout and
	// that error is returned below like any other.
	if err = conn.SetDeadline(deadline); err != nil {
		return serr.Wrap(err, "Error setting the mail server connection deadline")
	}

	// TODO - Wrap and return all error below
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return serr.Wrap(err, "Error creating smtp client")
	}

	// Auth
	auth := smtp.PlainAuth("", cfg.AccountEmail, cfg.Word, host)
	if err = cl.Auth(auth); err != nil {
		return serr.Wrap(err, "Error setting up smtp client auth", "account", cfg.AccountEmail)
	}

	// From is required in the client
	if err = cl.Mail(cfg.AccountEmail); err != nil {
		return serr.Wrap(err, "Error applying From address to smtp client")
	}

	// Bcc - these must not be included in the mail body
	for _, bcc := range cfg.BCCs {
		eml := rpl.Replace(bcc)
		if err := cl.Rcpt(eml); err != nil {
			log.Println("Error applying bcc address: " + eml, err)
			continue
		}
	}

	// To
	var strTos []string
	for _, to := range cfg.ToAddrs {
		if err = cl.Rcpt(to); err != nil {
			log.Println("Error applying to address: " + to, err)
			continue
		}
		strTos = append(strTos, rpl.Replace(to))
	}

	// Data
	w, err := cl.Data() // get a data writer from the server
	if err != nil {
		return serr.Wrap(err, "Error obtaining a writer from the smtp server")
	}

	// Setup Mail headers
	headers := make(map[string]string)
	headers["Content-Type"] = "text/html; charset=\"UTF-8\""
	headers["Content-Transfer-Encoding"] = "base64"
	if cfg.FromName != "" {
		headers["From"] = cfg.FromName
	}
	headers["To"] = strings.Join(strTos, ",") // don't include bcc here
	headers["Subject"] = cfg.Subject

	// Setup message
	message := ""
	for k,v := range headers {
		message += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	message += "\r\n" + base64.StdEncoding.EncodeToString([]byte(cfg.Body))

	_, err = w.Write([]byte(message))
	if err != nil {
		return serr.Wrap(err, "Error writing email message to server")
	}

	// Close sends the closing "." and reads the server's verdict on the
	// message: 250 means accepted, any other reply means it was not.
	// Gmail refuses here, after the whole message has arrived, for things it
	// can only judge from the content (size, policy, spam), and a timeout
	// waiting for the verdict also lands here. Either way the message is not
	// known to be delivered, so this is the send's result and is returned.
	// Up to v1.0.2 it was only logged and the call fell through to QUIT, which
	// a server still answers after a refusal, so a refused message returned
	// nil and the caller believed it was sent.
	// No QUIT is attempted on this path: the deferred conn.Close ends the
	// session, as on every other error return.
	if err = w.Close(); err != nil {
		return serr.Wrap(err, "Mail server did not accept the message")
	}

	err = cl.Quit()
	if err != nil {
		return serr.Wrap(err, "Error quitting client")
	}

	return
}

