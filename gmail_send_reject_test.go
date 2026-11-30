package gmail_send

// Tests that a message the server refuses is reported as an error (v1.0.3).
//
// SMTP gives the verdict on a message only after it has been sent: the
// client streams the body after DATA, ends it with a line holding just ".",
// and the server's reply to that "." accepts (250) or refuses the message.
// net/smtp delivers that reply as the error from the DATA writer's Close.
//
//   client                         server
//   DATA                     --->
//                            <---  354 Go ahead
//   headers, body, "."       --->
//                            <---  250 queued         (sent)
//                                  or 4xx / 5xx       (refused: this test)
//   QUIT                     --->
//                            <---  221 Bye
//
// Up to v1.0.2 GmailSend only logged the Close error and went on to QUIT.
// The server still says goodbye after a refusal, so QUIT succeeded and
// GmailSend returned nil for a message that was never delivered. Every case
// below returns nil under v1.0.2.

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestRejectedMessageReturnsError(t *testing.T) {
	cases := []struct {
		name, reply string
	}{
		// Permanent refusals, the kind Gmail sends for oversized or
		// blocked mail
		{"size", "552 5.3.4 Your message exceeded Google's message size limits"},
		{"policy", "550 5.7.1 Message blocked by policy"},
		// A temporary refusal is still undelivered: the caller must know to
		// retry rather than assume it went out
		{"temporary", "451 4.3.0 Mail server temporarily rejected message"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, leaf := newTestCert(t, []net.IP{net.ParseIP("127.0.0.1")}, nil)
			s := startFakeSMTPScript(t, cert, fakeScript{
				reject: map[string]string{"DATAEND": tc.reply},
				idle:   3 * time.Second,
			})
			useServer(t, s.addr, trustOnly(leaf))

			_, err := sendWithGuard(t)
			if err == nil {
				t.Fatal("GmailSend returned nil though the server refused the message")
			}
			// The server's reply comes back in the error, so a caller's log
			// says why Gmail refused it
			if code := strings.Fields(tc.reply)[0]; !strings.Contains(err.Error(), code) {
				t.Errorf("want the server's %s reply in the error, got: %v", code, err)
			}

			s.wait(t)
			// The refusal came at the ".", after the whole message arrived,
			// not at an earlier command
			if !strings.Contains(s.data, "Subject: Hello\r\n") {
				t.Errorf("server did not receive the message before refusing it:\n%s", s.data)
			}
			requireClientClosed(t, s.endErr)
		})
	}
}
