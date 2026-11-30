# Gmail Send

So you want to send email programmatically. You have a Gmail account, yes? Then why pay for some other service when you can send through gmail for free?
Obviously you can't send too many.

## Usage

```go
package main

import (
    "log"
    gmail "github.com/rohanthewiz/gmail_send"
)

func main() {
    cfg := gmail.GSMTPConfig{
        AccountEmail: "youraccount@gmail.com",
        Word:         "secret", // Can use an app password here (Enable MFA then setup app password)
        FromName:     "Gmail Send Test",
        Subject:      "Test Mail",
        ToAddrs:      []string{"recipient@gmail.com"},
        BCCs:         []string{"bccRecipient@gmail.com"},
        Body:        `<body>This <span style="font-style:italic">is</span> an <b>example</b> body.<br>It contains two lines.</body>`,
    }
    
    err := gmail.GmailSend(cfg)
    if err != nil {
        log.Println(err)
    }
}
```

## Behavior

- **Verified TLS.** The connection to `smtp.gmail.com:465` is TLS from the first byte, and Gmail's certificate is checked against the system's root certificates (since v1.0.1). Your app password is only sent to the real Gmail.
- **Time limits.** Connecting and the TLS handshake must finish within 30 seconds, and the whole call within 2 minutes (since v1.0.2). A stalled connection returns a timeout error instead of blocking the caller forever.
- **No leaked connections.** The connection is closed on every return, error or not (since v1.0.2).
- **Refused messages are errors.** If Gmail refuses the message after receiving it (size, policy, spam), `GmailSend` returns an error carrying Gmail's reply (since v1.0.3). Earlier versions logged that refusal and returned nil. A refused recipient (RCPT) is still only logged, so a message that reaches some recipients still returns nil.
