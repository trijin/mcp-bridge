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

func fetchIncomingCIMD(ctx context.Context, client *http.Client, id string, redirects []string) (incomingCIMDResult, incomingCIMDHTTPMetadata, error) {
	var zero incomingCIMDResult
	var response incomingCIMDHTTPMetadata
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return zero, response, errCIMDDocument
	}
	req.Header.Set("Accept", "application/json")
	response.started = time.Now()
	resp, err := client.Do(req)
	response.received = time.Now()
	if err != nil {
		return zero, response, errCIMDFetch
	}
	defer resp.Body.Close()
	contentType, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Type")) != 1 ||
		contentType != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > incomingCIMDMaxBody {
		return zero, response, errCIMDDocument
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, incomingCIMDMaxBody+1))
	if err != nil || len(body) > incomingCIMDMaxBody || !utf8.Valid(body) {
		return zero, response, errCIMDDocument
	}
	response.header = resp.Header
	doc, err := parseIncomingCIMD(body, id, redirects)
	return doc, response, err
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

func parseIncomingCIMD(body []byte, id string, redirects []string) (incomingCIMDResult, error) {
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
	if doc.ClientID != id || !slices.Contains(responses, "code") || !slices.Contains(grants, "authorization_code") ||
		!slices.Contains(methods, "none") {
		return zero, errCIMDAuthorityChanged
	}
	for _, redirect := range redirects {
		if !slices.Contains(doc.RedirectURIs, redirect) {
			return zero, errCIMDAuthorityChanged
		}
	}
	doc.RedirectURIs = redirects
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
