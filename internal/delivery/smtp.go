package delivery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type mailChannel struct {
	address, host, from, to, user, password string
	port                                    uint64
}

func mailSettings(config map[string]string) (mailChannel, error) {
	address := config["smtp_addr"]
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	from, to := config["from"], config["to"]
	if err != nil || host == "" || portErr != nil || number == 0 || !validMailbox(from) || !validMailbox(to) {
		return mailChannel{}, errConfig
	}
	user, password := config["smtp_user"], config["smtp_password"]
	if (user == "") != (password == "") || strings.ContainsRune(user, 0) || strings.ContainsRune(password, 0) {
		return mailChannel{}, errConfig
	}

	return mailChannel{address: address, host: host, port: number, from: from, to: to, user: user, password: password}, nil
}

func (w *Worker) sendMail(ctx context.Context, config map[string]string, title, message string, roots *x509.CertPool) error {
	c, err := mailSettings(config)
	if err != nil {
		return err
	}
	conn, err := w.dial(ctx, "tcp", c.address)
	if err != nil {
		return errSend
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return errSend
	}

	tlsConfig := &tls.Config{ServerName: c.host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	var smtpConn net.Conn = conn
	if c.port == 465 {
		smtpConn = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(smtpConn, c.host)
	if err != nil {
		return errSend
	}
	defer client.Close()
	if c.port != 465 {
		if supported, _ := client.Extension("STARTTLS"); !supported || client.StartTLS(tlsConfig) != nil {
			return errSend
		}
	}
	if c.user != "" {
		if err := client.Auth(smtp.PlainAuth("", c.user, c.password, c.host)); err != nil {
			return errSend
		}
	}
	if err := client.Mail(c.from); err != nil {
		return errSend
	}
	if err := client.Rcpt(c.to); err != nil {
		return errSend
	}
	writer, err := client.Data()
	if err != nil {
		return errSend
	}
	if err := writeMail(writer, c.from, c.to, title, message); err != nil {
		return errSend
	}
	// SMTP accepts the message when the DATA terminator is acknowledged.
	if err := writer.Close(); err != nil {
		return errSend
	}
	return nil
}

func validMailbox(value string) bool {
	if strings.ContainsAny(value, "\r\n<>") {
		return false
	}
	addr, err := mail.ParseAddress(value)
	return err == nil && addr.Address == value
}

func writeMail(w io.Writer, from, to, title, message string) error {
	if _, err := fmt.Fprintf(w, "From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
		from, to, mime.QEncoding.Encode("UTF-8", title), time.Now().Format(time.RFC1123Z)); err != nil {
		return err
	}
	body := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(body, message); err != nil {
		return err
	}
	return body.Close()
}
