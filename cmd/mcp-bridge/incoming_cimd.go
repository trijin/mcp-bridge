package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/gateway"
)

const incomingCIMDMaxBody = 5000

var errCIMDDocument = errors.New("документ CIMD не соответствует профилю")
var errCIMDAuthorityChanged = errors.New("документ CIMD не подтверждает идентификатор, метод, grant или callback")
var errCIMDProfile = errors.New("документ CIMD выходит за границы публичного профиля")
var errCIMDFetch = errors.New("не удалось получить документ CIMD")
var errCIMDSelection = errors.New("требуются точный публичный HTTPS URL CIMD и от одного до четырёх callback URI")
var errCIMDCallback = errors.New("недопустимый или повторный callback CIMD")

func runIncomingCIMDPreflight(ctx context.Context, client *http.Client, output io.Writer, args []string) error {
	if err := validateIncomingCIMDArgs(args); err != nil {
		return err
	}
	doc, _, err := fetchIncomingCIMD(ctx, client, args[0], args[1:])
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(doc)
}

func validateIncomingCIMDArgs(args []string) error {
	if len(args) < 2 || len(args) > 5 || !validIncomingCIMDURL(args[0]) {
		return errCIMDSelection
	}
	for i, redirect := range args[1:] {
		if !validIncomingCIMDRedirect(redirect) || slices.Contains(args[1:i+1], redirect) {
			return errCIMDCallback
		}
	}
	return nil
}

type incomingCIMDHTTPMetadata struct {
	header            http.Header
	started, received time.Time
}

type incomingCIMDFailureKind uint8

const (
	incomingCIMDTemporary incomingCIMDFailureKind = iota + 1
	incomingCIMDNetworkDenied
	incomingCIMDUnexpectedStatus
	incomingCIMDInvalidDocument
	incomingCIMDChangedAuthority
	incomingCIMDUnsupportedProfile
	incomingCIMDInvalidID
)

type incomingCIMDFailure struct {
	kind incomingCIMDFailureKind
	err  error
}

type incomingCIMDDirectTransport struct {
	http.RoundTripper
}

func (t incomingCIMDDirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err != nil || resp == nil || resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return resp, err
	}
	// http.Client parses Location before calling CheckRedirect. Suppress it
	// so all redirects are classified from the status, even with a bad URL.
	direct := *resp
	direct.Header = resp.Header.Clone()
	direct.Header.Del("Location")
	return &direct, nil
}

func fetchIncomingCIMD(ctx context.Context, client *http.Client, id string, redirects []string) (incomingCIMDResult, incomingCIMDHTTPMetadata, error) {
	if err := validateIncomingCIMDArgs(append([]string{id}, redirects...)); err != nil {
		return incomingCIMDResult{}, incomingCIMDHTTPMetadata{}, err
	}
	doc, response, failure := loadIncomingCIMD(ctx, client, id)
	if failure != nil && failure.kind != incomingCIMDUnsupportedProfile {
		return incomingCIMDResult{}, response, failure.err
	}
	// A manual recheck can verify the loss of callback or refresh authority
	// even if a document also advertises an unsupported profile.
	for _, redirect := range redirects {
		if !doc.allowsCallback(redirect) {
			return incomingCIMDResult{}, response, errCIMDAuthorityChanged
		}
	}
	doc.RedirectURIs = redirects
	if failure != nil {
		return doc, response, failure.err
	}
	return doc, response, nil
}

func loadIncomingCIMD(ctx context.Context, client *http.Client, id string) (incomingCIMDResult, incomingCIMDHTTPMetadata, *incomingCIMDFailure) {
	var zero incomingCIMDResult
	var response incomingCIMDHTTPMetadata
	if !validIncomingCIMDURL(id) {
		return zero, response, &incomingCIMDFailure{incomingCIMDInvalidID, errCIMDDocument}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return zero, response, &incomingCIMDFailure{incomingCIMDInvalidID, errCIMDDocument}
	}
	req.Header.Set("Accept", "application/json")
	direct := *client
	transport := direct.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	direct.Transport = incomingCIMDDirectTransport{transport}
	response.started = time.Now()
	resp, err := direct.Do(req)
	response.received = time.Now()
	if err != nil {
		// The transport detaches dials from request cancellation to allow
		// reuse. CIMD disables keep-alive, so discard abandoned dials too.
		client.CloseIdleConnections()
		kind := incomingCIMDTemporary
		if errors.Is(err, gateway.ErrNetworkPolicyDenied) {
			kind = incomingCIMDNetworkDenied
		}
		return zero, response, &incomingCIMDFailure{kind, errCIMDFetch}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		kind := incomingCIMDUnexpectedStatus
		if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode >= 500 && resp.StatusCode < 600 {
			kind = incomingCIMDTemporary
		}
		return zero, response, &incomingCIMDFailure{kind, errCIMDDocument}
	}
	contentType, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || len(resp.Header.Values("Content-Type")) != 1 ||
		contentType != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > incomingCIMDMaxBody {
		return zero, response, &incomingCIMDFailure{incomingCIMDInvalidDocument, errCIMDDocument}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, incomingCIMDMaxBody+1))
	if err != nil {
		return zero, response, &incomingCIMDFailure{incomingCIMDTemporary, errCIMDDocument}
	}
	if len(body) > incomingCIMDMaxBody || !utf8.Valid(body) {
		return zero, response, &incomingCIMDFailure{incomingCIMDInvalidDocument, errCIMDDocument}
	}
	response.header = resp.Header
	doc, err := parseIncomingCIMD(body, id)
	switch err {
	case nil:
		return doc, response, nil
	case errCIMDAuthorityChanged:
		return zero, response, &incomingCIMDFailure{incomingCIMDChangedAuthority, err}
	case errCIMDProfile:
		// The partial projection is for manual recheck only. A non-nil
		// failure always makes the response ineligible for automatic reuse.
		return doc, response, &incomingCIMDFailure{incomingCIMDUnsupportedProfile, err}
	default:
		return zero, response, &incomingCIMDFailure{incomingCIMDInvalidDocument, err}
	}
}

func validIncomingCIMDURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || len(value) > 2048 || u.Scheme != "https" || u.User != nil ||
		u.Host == "" || u.Host != strings.ToLower(u.Host) || u.Host != u.Hostname() ||
		u.Path == "" || u.Path == "/" || path.Clean(u.Path) != u.Path || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || value != u.String() || strings.ContainsAny(value, "#\\%") {
		return false
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return false
	}
	_, err = canonicalOrigin("https://" + u.Host)
	return err == nil && publicCIMDHost(u.Host)
}

func validIncomingCIMDRedirect(raw string) bool {
	if !core.ValidIncomingOAuthRedirect(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	query, err := url.QueryUnescape(u.RawQuery)
	if err != nil || strings.ContainsAny(u.Path, "*{}") || strings.ContainsAny(query, "*{}") {
		return false
	}
	return u.Scheme == "https" || ((u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") && u.Port() != "")
}

type incomingCIMDResult struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
	Refresh      bool     `json:"refresh_token_supported"`
}

func (doc incomingCIMDResult) allowsCallback(redirect string) bool {
	return validIncomingCIMDRedirect(redirect) && slices.Contains(doc.RedirectURIs, redirect)
}

func parseIncomingCIMD(body []byte, id string) (incomingCIMDResult, error) {
	var zero incomingCIMDResult
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if !validIncomingCIMDJSON(dec, 0) {
		return zero, errCIMDDocument
	}
	var fields map[string]json.RawMessage
	if _, err := dec.Token(); err != io.EOF || json.Unmarshal(body, &fields) != nil {
		return zero, errCIMDDocument
	}
	var doc incomingCIMDResult
	var grants, responses, methods []string
	var method string
	for name, out := range map[string]any{
		"client_id": &doc.ClientID, "client_name": &doc.ClientName, "redirect_uris": &doc.RedirectURIs,
		"grant_types": &grants, "response_types": &responses,
		"token_endpoint_auth_method": &method, "token_endpoint_auth_methods_supported": &methods,
	} {
		if raw := fields[name]; raw != nil && (string(raw) == "null" || json.Unmarshal(raw, out) != nil) {
			return zero, errCIMDDocument
		}
	}
	if doc.ClientID == "" || strings.TrimSpace(doc.ClientName) == "" || len(doc.ClientName) > 256 ||
		strings.ContainsFunc(doc.ClientName, unicode.IsControl) || len(doc.RedirectURIs) > 8 ||
		!validIncomingCIMDList(grants) || !validIncomingCIMDList(responses) || !validIncomingCIMDList(methods) ||
		(fields["token_endpoint_auth_method"] != nil && method == "") ||
		(fields["token_endpoint_auth_method"] != nil && fields["token_endpoint_auth_methods_supported"] != nil &&
			!slices.Contains(methods, method)) {
		return zero, errCIMDDocument
	}
	for i, redirect := range doc.RedirectURIs {
		if !validIncomingCIMDRedirect(redirect) || slices.Contains(doc.RedirectURIs[:i], redirect) {
			return zero, errCIMDDocument
		}
	}
	if methods == nil && method != "" {
		methods = []string{method}
	}
	if doc.ClientID != id || len(doc.RedirectURIs) == 0 || !slices.Contains(responses, "code") || !slices.Contains(grants, "authorization_code") ||
		!slices.Contains(methods, "none") {
		return zero, errCIMDAuthorityChanged
	}
	doc.Refresh = slices.Contains(grants, "refresh_token")
	// Only the public intersection is installed. Ignore the known asymmetric
	// alternatives and never use their key metadata to authenticate the client.
	if raw := fields["jwks_uri"]; raw != nil && slices.Contains(methods, "private_key_jwt") {
		var jwksURI string
		if json.Unmarshal(raw, &jwksURI) != nil || !validIncomingCIMDURL(jwksURI) {
			// Preserve the parsed grants so recheck can still revoke a lost refresh grant.
			return doc, errCIMDProfile
		}
	}
	if !slices.Equal(responses, []string{"code"}) ||
		slices.ContainsFunc(grants, func(grant string) bool {
			return grant != "authorization_code" && grant != "refresh_token" && grant != "urn:ietf:params:oauth:grant-type:jwt-bearer"
		}) ||
		slices.ContainsFunc(methods, func(method string) bool { return method != "none" && method != "private_key_jwt" }) ||
		fields["client_secret"] != nil || fields["client_secret_expires_at"] != nil ||
		fields["jwks"] != nil || (fields["jwks_uri"] != nil && !slices.Contains(methods, "private_key_jwt")) {
		return doc, errCIMDProfile
	}
	return doc, nil
}

func validIncomingCIMDList(values []string) bool {
	for i, value := range values {
		if strings.TrimSpace(value) == "" || strings.ContainsFunc(value, unicode.IsControl) ||
			slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func validIncomingCIMDJSON(dec *json.Decoder, depth int) bool {
	token, err := dec.Token()
	if err != nil {
		return false
	}
	open, list := token.(json.Delim)
	if !list {
		return true
	}
	if depth >= 12 || (open != '{' && open != '[') {
		return false
	}
	keys := make(map[string]bool)
	for dec.More() {
		if open == '{' {
			token, err := dec.Token()
			key, ok := token.(string)
			if err != nil || !ok || keys[key] {
				return false
			}
			keys[key] = true
		}
		if !validIncomingCIMDJSON(dec, depth+1) {
			return false
		}
	}
	_, err = dec.Token()
	return err == nil
}
