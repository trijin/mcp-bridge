package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mcp-bridge/internal/gateway"
)

type incomingCIMDTransport func(*http.Request) (*http.Response, error)

func (f incomingCIMDTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func chatGPTShapeCIMDDocument(id, callback string) string {
	return `{"client_id":"` + id + `","client_name":"Fixture","redirect_uris":["` + callback +
		`"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],` +
		`"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],` +
		`"response_types":["code"],"token_endpoint_auth_signing_alg":"RS256","jwks_uri":"https://publisher.fixture.domain.com/jwks.json"}`
}

func TestIncomingCIMDPreflight(t *testing.T) {
	const id = "https://clients.fixture.domain.com/metadata.json"
	const callback = "http://127.0.0.1:6276/oauth/callback"
	const document = `{"client_id":"` + id + `","client_name":"Fixture","redirect_uris":["` + callback +
		`","https://callbacks.fixture.domain.com/unused"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	for _, tt := range []struct {
		name, body string
		status     int
		success    bool
	}{
		{"valid", document, 200, true},
		{"ChatGPT metadata shape", chatGPTShapeCIMDDocument(id, callback), 200, true},
		{"redirect", document, 307, false},
		{"oversize", document + strings.Repeat(" ", incomingCIMDMaxBody), 200, false},
		{"nested duplicate", `{"extra":{"label":1,"label":2},` + document[1:], 200, false},
		{"overdeep", `{"extra":` + strings.Repeat("[", 13) + "0" + strings.Repeat("]", 13) + "," + document[1:], 200, false},
		{"mismatched id", strings.Replace(document, id, id+"/other", 1), 200, false},
		{"missing callback", strings.Replace(document, callback, callback+"/other", 1), 200, false},
		{"missing method", strings.TrimSuffix(document, `,"token_endpoint_auth_method":"none"}`) + "}", 200, false},
		{"conflicting methods", document[:len(document)-1] + `,"token_endpoint_auth_methods_supported":["private_key_jwt"]}`, 200, false},
		{"secret", document[:len(document)-1] + `,"client_secret":"fixture"}`, 200, false},
		{"jwks", document[:len(document)-1] + `,"jwks":{"keys":[]}}`, 200, false},
		{"wrong grant", strings.Replace(document, "authorization_code", "client_credentials", 1), 200, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			client := &http.Client{Transport: incomingCIMDTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.URL.String() != id || r.Method != http.MethodGet ||
					r.Header.Get("Accept") != "application/json" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
					return nil, errors.New("unexpected fixture request")
				}
				return &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(tt.body)), Request: r}, nil
			})}
			var result bytes.Buffer
			err := runIncomingCIMDPreflight(t.Context(), client, &result, []string{id, callback})
			if (err == nil) != tt.success || requests != 1 || tt.success != strings.Contains(result.String(), callback) ||
				strings.Contains(result.String(), "unused") {
				t.Fatal("unexpected preflight result or requests", err)
			}
		})
	}
}

func TestIncomingCIMDPreflightTLS(t *testing.T) {
	const host = "clients.fixture.domain.com"
	const callback = "https://callbacks.fixture.domain.com/complete"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var redirects, documents atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			redirects.Add(1)
			http.Redirect(w, r, "/document", http.StatusTemporaryRedirect)
		case "/document":
			documents.Add(1)
			if r.Host != host || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" ||
				r.Header.Get("Cookie") != "" || r.Header.Get("Accept") != "application/json" {
				t.Error("unexpected preflight request")
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"client_id":"https://`+host+`/document","client_name":"Fixture","redirect_uris":["`+callback+
				`"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_methods_supported":["none"]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	client := gateway.NewIncomingCIMDHTTPClient()
	transport := client.Transport.(*http.Transport)
	// Route only this test's fixed authority to its TLS fixture. IP policy is
	// tested independently through the production dial adapter.
	dialFixture := func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		if endpoint != host+":443" {
			return nil, errors.New("unexpected fixture endpoint")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	transport.DialContext = dialFixture
	var output bytes.Buffer
	if err := runIncomingCIMDPreflight(t.Context(), client, &output, []string{"https://" + host + "/document", callback}); err == nil ||
		documents.Load() != 0 || output.Len() != 0 {
		t.Fatal("untrusted TLS certificate was accepted", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	client = gateway.NewIncomingCIMDHTTPClient()
	transport = client.Transport.(*http.Transport)
	transport.DialContext = dialFixture
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	if err := runIncomingCIMDPreflight(t.Context(), client, &output, []string{"https://" + host + "/redirect", callback}); err == nil ||
		redirects.Load() != 1 || documents.Load() != 0 || output.Len() != 0 {
		t.Fatal("redirect was accepted or followed", err)
	}
	if err := runIncomingCIMDPreflight(t.Context(), client, &output, []string{"https://" + host + "/document", callback}); err != nil ||
		documents.Load() != 1 || !strings.Contains(output.String(), `"refresh_token_supported":false`) {
		t.Fatal("valid document was not accepted", err)
	}
}

func TestIncomingCIMDPublicIntersection(t *testing.T) {
	const id = "https://publisher.fixture.domain.com/doc"
	const callback = "https://publisher.fixture.domain.com/callback"
	document := chatGPTShapeCIMDDocument(id, callback)
	for _, tt := range []struct {
		name, from, to string
		wantErr        error
	}{
		{"methods list only", `"token_endpoint_auth_method":"private_key_jwt",`, "", nil},
		{"none removed", `"none","private_key_jwt"`, `"private_key_jwt"`, errCIMDAuthorityChanged},
		{"no public grant", `"authorization_code",`, "", errCIMDAuthorityChanged},
		{"no code response", `["code"]`, `["token"]`, errCIMDAuthorityChanged},
		{"empty response list", `["code"]`, `[]`, errCIMDAuthorityChanged},
		{"conflicting preference", `"none","private_key_jwt"`, `"none"`, errCIMDDocument},
		{"shared secret method", `"none","private_key_jwt"`, `"none","private_key_jwt","client_secret_jwt"`, errCIMDProfile},
		{"shared secret field", `"jwks_uri":`, `"client_secret":"fixture","jwks_uri":`, errCIMDProfile},
		{"unknown grant", `"urn:ietf:params:oauth:grant-type:jwt-bearer"`, `"client_credentials"`, errCIMDProfile},
		{"duplicate method", `"none","private_key_jwt"`, `"none","private_key_jwt","none"`, errCIMDDocument},
		{"duplicate grant", `"authorization_code",`, `"authorization_code","authorization_code",`, errCIMDDocument},
		{"duplicate response", `["code"]`, `["code","code"]`, errCIMDDocument},
		{"null list item", `"none","private_key_jwt"`, `"none",null,"private_key_jwt"`, errCIMDDocument},
		{"empty methods list", `["none","private_key_jwt"]`, `[]`, errCIMDDocument},
		{"malformed jwks uri", `"https://publisher.fixture.domain.com/jwks.json"`, `3`, errCIMDProfile},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := strings.Replace(document, tt.from, tt.to, 1)
			if body == document {
				t.Fatal("fixture replacement missed")
			}
			doc, err := parseIncomingCIMD([]byte(body), id, []string{callback})
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && !doc.Refresh) {
				t.Fatal("unexpected projection", doc, err)
			}
		})
	}
}

func TestIncomingCIMDPreflightRejectsInputWithoutRequest(t *testing.T) {
	client := &http.Client{Transport: incomingCIMDTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input reached the transport")
		return nil, errors.New("unexpected")
	})}
	for _, args := range [][]string{
		{"https://127.0.0.1/doc", "https://callbacks.fixture.domain.com/cb"},
		{"https://clients.fixture.domain.com/dir/../doc", "https://callbacks.fixture.domain.com/cb"},
		{"https://clients.fixture.domain.com/doc?x=1", "https://callbacks.fixture.domain.com/cb"},
		{"https://clients.fixture.domain.com/doc", "http://localhost:8070/cb"},
		{"https://clients.fixture.domain.com/doc", "https://callbacks.fixture.domain.com/cb?state=bad"},
		{"https://clients.fixture.domain.com/doc", "https://callbacks.fixture.domain.com/cb/*"},
		{"https://clients.fixture.domain.com/doc", "https://callbacks.fixture.domain.com/cb/%2A"},
		{"https://clients.fixture.domain.com/doc", "https://callbacks.fixture.domain.com/cb?path=%7Bid%7D"},
	} {
		if err := runIncomingCIMDPreflight(t.Context(), client, io.Discard, args); err == nil {
			t.Fatal("invalid command succeeded")
		}
	}
}
