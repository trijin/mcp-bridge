package delivery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"mcp-bridge/internal/core"
)

func TestSMTPTLSDelivery(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"mail.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(t, err)
	root, err := x509.ParseCertificate(der)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}

	for _, port := range []string{"465", "587"} {
		t.Run(port, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			must(t, server.SetDeadline(time.Now().Add(5*time.Second)))
			result := make(chan error, 1)
			go func() {
				defer server.Close()
				result <- serveTLSMail(server, tlsConfig, port == "465")
			}()
			worker := &Worker{dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
			config := map[string]string{
				"smtp_addr": "mail.example:" + port, "smtp_user": "user", "smtp_password": "pass",
				"from": "sender@example.com", "to": "recipient@example.com",
			}
			ctx, cancel := context.WithTimeout(t.Context(), sendTimeout)
			defer cancel()
			sendErr := worker.sendMail(ctx, config, notificationTitle("upstream_added"), "Пример", roots)
			must(t, <-result)
			must(t, sendErr)
		})
	}
}

func serveTLSMail(conn net.Conn, tlsConfig *tls.Config, implicit bool) error {
	if implicit {
		conn = tls.Server(conn, tlsConfig)
	}
	smtp := textproto.NewConn(conn)
	if err := smtp.PrintfLine("220 SMTP ready"); err != nil {
		return err
	}
	if line, err := smtp.ReadLine(); err != nil || !strings.HasPrefix(line, "EHLO ") {
		return fmt.Errorf("expected EHLO, got %q (%v)", line, err)
	}
	if !implicit {
		if err := smtp.PrintfLine("250-mail.example\r\n250 STARTTLS"); err != nil {
			return err
		}
		if line, err := smtp.ReadLine(); err != nil || line != "STARTTLS" {
			return fmt.Errorf("expected STARTTLS, got %q (%v)", line, err)
		}
		if err := smtp.PrintfLine("220 STARTTLS ready"); err != nil {
			return err
		}
		smtp = textproto.NewConn(tls.Server(conn, tlsConfig))
		if line, err := smtp.ReadLine(); err != nil || !strings.HasPrefix(line, "EHLO ") {
			return fmt.Errorf("expected EHLO after STARTTLS, got %q (%v)", line, err)
		}
	}
	for _, step := range []struct{ response, command string }{
		{"250-mail.example\r\n250 AUTH PLAIN", "AUTH PLAIN AHVzZXIAcGFzcw=="},
		{"235 authenticated", "MAIL FROM:<sender@example.com>"},
		{"250 sender accepted", "RCPT TO:<recipient@example.com>"},
		{"250 recipient accepted", "DATA"},
	} {
		if err := smtp.PrintfLine("%s", step.response); err != nil {
			return err
		}
		if line, err := smtp.ReadLine(); err != nil || line != step.command {
			return fmt.Errorf("expected %q, got %q (%v)", step.command, line, err)
		}
	}
	if err := smtp.PrintfLine("354 send message"); err != nil {
		return err
	}
	message, err := mail.ReadMessage(smtp.DotReader())
	if err != nil {
		return err
	}
	body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil || string(body) != "Пример\n" {
		return fmt.Errorf("unexpected SMTP message %q (%v)", body, err)
	}
	return smtp.PrintfLine("250 message accepted")
}

func TestSMTPRequiresTLSBeforeCredentials(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverResult := make(chan error, 1)
	go func() {
		if _, err := fmt.Fprint(server, "220 SMTP ready\r\n"); err != nil {
			serverResult <- err
			return
		}
		reader := bufio.NewReader(server)
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "EHLO ") {
			serverResult <- fmt.Errorf("expected EHLO, got %q (%v)", line, err)
			return
		}
		if _, err := fmt.Fprint(server, "250-mail.example\r\n250 AUTH PLAIN\r\n"); err != nil {
			serverResult <- err
			return
		}
		if line, err = reader.ReadString('\n'); err != io.EOF {
			serverResult <- fmt.Errorf("unexpected SMTP command %q (%v)", line, err)
			return
		}
		serverResult <- nil
	}()
	worker := &Worker{dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	channel := core.Channel{Kind: "email", Config: map[string]string{
		"smtp_addr": "mail.example:587", "smtp_user": "example-user", "smtp_password": "example-password",
		"from": "sender@example.com", "to": "recipient@example.com",
	}}
	if err := worker.Send(t.Context(), channel, "upstream_added", "Example"); err != errSend {
		t.Fatalf("expected a delivery error, got %v", err)
	}
	must(t, <-serverResult)
}

func TestMailContentAndMailboxValidation(t *testing.T) {
	for _, invalid := range []string{"sender@example.com\r\nBcc: other@example.com", "Name <sender@example.com>", "bad address"} {
		if validMailbox(invalid) {
			t.Fatalf("accepted invalid mailbox %q", invalid)
		}
	}
	var raw bytes.Buffer
	must(t, writeMail(&raw, "sender@example.com", "recipient@example.com", "Уведомление", "Пример\nПодключение"))
	message, err := mail.ReadMessage(&raw)
	must(t, err)
	subject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	must(t, err)
	body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	must(t, err)
	if subject != "Уведомление" || string(body) != "Пример\r\nПодключение" {
		t.Fatalf("unexpected MIME message %q %q", subject, body)
	}
}
