package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	oauthResourceWellKnown = "/.well-known/oauth-protected-resource"
	oauthServerWellKnown   = "/.well-known/oauth-authorization-server"
	oidcServerWellKnown    = "/.well-known/openid-configuration"
	oauthMetadataLimit     = 128 << 10
	oauthChallengeLimit    = 8 << 10
	oauthDiscoveryTimeout  = 25 * time.Second
)

var errOAuthDiscovery = errors.New("не удалось обнаружить параметры OAuth внешнего MCP")

type oauthResourceDiscovery struct {
	resource       string
	issuers        []string
	challengeScope string
	scopes         []string
}

type oauthServerDiscovery struct {
	issuer, authorizationEndpoint, tokenEndpoint, registrationEndpoint string
	pkceMethods, tokenAuthMethods, responseTypes, grantTypes           []string
	issuerParameter, clientMetadataDocument                            bool
}

// discoverOAuthResource can reuse a response from a credential-free MCP request
// sent through the gateway network policy. The caller retains its body.
func (b CoreBackend) discoverOAuthResource(ctx context.Context, resource string, probe *http.Response) (oauthResourceDiscovery, error) {
	return discoverOAuthResource(ctx, oauthDiscoveryHTTPClient(b.NetworkPolicy), resource, probe)
}

// discoverOAuthIssuer resolves only an issuer advertised by validated resource metadata.
func (b CoreBackend) discoverOAuthIssuer(ctx context.Context, resource oauthResourceDiscovery, issuer string) (oauthServerDiscovery, error) {
	return discoverOAuthIssuer(ctx, oauthDiscoveryHTTPClient(b.NetworkPolicy), resource, issuer)
}

func oauthDiscoveryHTTPClient(policy func(context.Context) (NetworkPolicy, error)) *http.Client {
	client := HTTPClient(policy)
	check := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		req.Header.Del("Referer")
		if _, err := parseOAuthHTTPSURL(req.URL.String()); err != nil {
			return err
		}
		return check(req, via)
	}
	return client
}

func discoverOAuthResource(ctx context.Context, client *http.Client, resource string, probe *http.Response) (oauthResourceDiscovery, error) {
	ctx, cancel := context.WithTimeout(ctx, oauthDiscoveryTimeout)
	defer cancel()
	u, err := parseOAuthHTTPSURL(resource)
	if err != nil {
		return oauthResourceDiscovery{}, err
	}
	u.Host = strings.ToLower(u.Host)
	if u.EscapedPath() == "/" && u.RawQuery == "" && !u.ForceQuery {
		u.Path, u.RawPath = "", ""
	}
	target := u.String()
	if probe == nil {
		probe, err = oauthDiscoveryGet(ctx, client, target, "text/event-stream")
		if err != nil {
			return oauthResourceDiscovery{}, err
		}
		probe.Body.Close()
	}
	if probe.Request == nil || probe.Request.URL == nil {
		return oauthResourceDiscovery{}, errOAuthDiscovery
	}
	probedURL, err := parseOAuthHTTPSURL(probe.Request.URL.String())
	if err != nil || originHost(probedURL) != originHost(u) || originPort(probedURL) != originPort(u) {
		return oauthResourceDiscovery{}, errOAuthDiscovery
	}

	var metadataURL, challengeScope string
	switch probe.StatusCode {
	case http.StatusUnauthorized:
		params, err := oauthBearerChallenge(probe.Header.Values("WWW-Authenticate"))
		if err != nil {
			return oauthResourceDiscovery{}, err
		}
		metadataURL, challengeScope = params["resource_metadata"], params["scope"]
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusGone:
		// Some MCP transports reject GET before issuing an OAuth challenge.
	default:
		if probe.StatusCode < 200 || probe.StatusCode >= 300 {
			return oauthResourceDiscovery{}, errOAuthDiscovery
		}
	}

	origin := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	resourceMetadataURL := origin + oauthResourceWellKnown + strings.TrimSuffix(u.EscapedPath(), "/")
	if u.RawQuery != "" || u.ForceQuery {
		resourceMetadataURL += "?" + u.RawQuery
	}
	expectedResources := []string{target}
	locations := []string{resourceMetadataURL}
	switch {
	case metadataURL != "":
		if _, err := parseOAuthHTTPSURL(metadataURL); err != nil {
			return oauthResourceDiscovery{}, err
		}
		locations = []string{metadataURL}
		expectedResources[0] = probedURL.String()
	case resourceMetadataURL != origin+oauthResourceWellKnown:
		locations = append(locations, origin+oauthResourceWellKnown)
		expectedResources = append(expectedResources, origin)
	}

	fields, location, err := fetchOAuthMetadata(ctx, client, locations)
	if err != nil {
		return oauthResourceDiscovery{}, err
	}
	var advertisedResource string
	result := oauthResourceDiscovery{resource: expectedResources[0], challengeScope: challengeScope}
	err = fields.read(map[string]any{
		"resource": &advertisedResource, "authorization_servers": &result.issuers,
		"scopes_supported": &result.scopes,
	})
	if err != nil || advertisedResource != expectedResources[location] || len(result.issuers) == 0 {
		return oauthResourceDiscovery{}, errOAuthDiscovery
	}
	for _, issuer := range result.issuers {
		if _, err := parseOAuthIssuer(issuer); err != nil {
			return oauthResourceDiscovery{}, err
		}
	}
	return result, nil
}

func discoverOAuthIssuer(ctx context.Context, client *http.Client, resource oauthResourceDiscovery, issuer string) (oauthServerDiscovery, error) {
	ctx, cancel := context.WithTimeout(ctx, oauthDiscoveryTimeout)
	defer cancel()
	u, err := parseOAuthIssuer(issuer)
	if err != nil || !slices.Contains(resource.issuers, issuer) {
		return oauthServerDiscovery{}, errOAuthDiscovery
	}
	origin := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	locations := []string{origin + oauthServerWellKnown + path, origin + oidcServerWellKnown + path}
	if path != "" {
		locations = append(locations, origin+path+oidcServerWellKnown)
	}
	fields, _, err := fetchOAuthMetadata(ctx, client, locations)
	if err != nil {
		return oauthServerDiscovery{}, err
	}
	var result oauthServerDiscovery
	err = fields.read(map[string]any{
		"issuer": &result.issuer, "authorization_endpoint": &result.authorizationEndpoint,
		"token_endpoint": &result.tokenEndpoint, "registration_endpoint": &result.registrationEndpoint,
		"code_challenge_methods_supported": &result.pkceMethods, "token_endpoint_auth_methods_supported": &result.tokenAuthMethods,
		"response_types_supported": &result.responseTypes, "grant_types_supported": &result.grantTypes,
		"authorization_response_iss_parameter_supported": &result.issuerParameter,
		"client_id_metadata_document_supported":          &result.clientMetadataDocument,
	})
	if err != nil || result.issuer != issuer || len(result.responseTypes) == 0 {
		return oauthServerDiscovery{}, errOAuthDiscovery
	}
	endpoints := []string{result.authorizationEndpoint, result.tokenEndpoint}
	if _, present := fields["registration_endpoint"]; present {
		endpoints = append(endpoints, result.registrationEndpoint)
	}
	for _, endpoint := range endpoints {
		if _, err := parseOAuthHTTPSURL(endpoint); err != nil {
			return oauthServerDiscovery{}, err
		}
	}
	return result, nil
}

func parseOAuthHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return nil, errOAuthDiscovery
	}
	return u, nil
}

func parseOAuthIssuer(raw string) (*url.URL, error) {
	u, err := parseOAuthHTTPSURL(raw)
	if err != nil || u.RawQuery != "" || u.ForceQuery {
		return nil, errOAuthDiscovery
	}
	return u, nil
}

func oauthDiscoveryGet(ctx context.Context, client *http.Client, endpoint, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errOAuthDiscovery
	}
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errOAuthDiscovery
	}
	return resp, nil
}

// Parse RFC 9110 challenges without guessing at commas inside quoted values or
// overwriting duplicate parameters before using them as discovery inputs.
func oauthBearerChallenge(headers []string) (map[string]string, error) {
	var length int
	for _, header := range headers {
		length += len(header) + 1
	}
	if length > oauthChallengeLimit {
		return nil, errOAuthDiscovery
	}
	input := oauthChallengeInput(strings.Join(headers, ","))
	var bearer map[string]string
	for {
		input = oauthChallengeInput(strings.TrimLeft(string(input), " \t,"))
		if input == "" {
			return bearer, nil
		}
		scheme := input.token()
		if scheme == "" || input != "" && !strings.ContainsRune(" ,", rune(input[0])) {
			return nil, errOAuthDiscovery
		}
		input.skipWhitespace()
		isBearer := strings.EqualFold(scheme, "Bearer")
		params, err := input.params(!isBearer)
		if err != nil {
			return nil, err
		}
		if isBearer {
			for _, name := range []string{"resource_metadata", "scope"} {
				if value, present := params[name]; present && value == "" {
					return nil, errOAuthDiscovery
				}
			}
			if params["resource_metadata"] == "" && params["scope"] == "" {
				continue
			}
			if bearer != nil && (bearer["resource_metadata"] != params["resource_metadata"] || bearer["scope"] != params["scope"]) {
				return nil, errOAuthDiscovery
			}
			bearer = params
		}
	}
}

type oauthChallengeInput string

func (s *oauthChallengeInput) skipWhitespace() {
	*s = oauthChallengeInput(strings.TrimLeft(string(*s), " \t"))
}

func (s *oauthChallengeInput) token() string {
	end := strings.IndexFunc(string(*s), func(r rune) bool {
		return !oauthASCIIAlphanumeric(r) && !strings.ContainsRune("!#$%&'*+-.^`_|~", r)
	})
	if end < 0 {
		end = len(*s)
	}
	token := string((*s)[:end])
	*s = (*s)[end:]
	return token
}

func oauthASCIIAlphanumeric(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func (s *oauthChallengeInput) params(allowToken68 bool) (map[string]string, error) {
	params := make(map[string]string)
	first, remaining, _ := strings.Cut(string(*s), ",")
	first = strings.TrimSpace(first)
	token68 := strings.TrimRight(first, "=")
	if allowToken68 && token68 != "" && strings.IndexFunc(token68, func(r rune) bool {
		return !oauthASCIIAlphanumeric(r) && !strings.ContainsRune("-._~+/", r)
	}) < 0 {
		*s = oauthChallengeInput(remaining)
		return params, nil
	}
	for *s != "" && (*s)[0] != ',' {
		next := *s
		key := strings.ToLower(next.token())
		next.skipWhitespace()
		if key == "" || next == "" || next[0] != '=' {
			return nil, errOAuthDiscovery
		}
		next = next[1:]
		next.skipWhitespace()
		value, err := next.value()
		if _, duplicate := params[key]; duplicate || err != nil {
			return nil, errOAuthDiscovery
		}
		params[key] = value
		next.skipWhitespace()
		if next != "" && next[0] != ',' {
			return nil, errOAuthDiscovery
		}
		*s = oauthChallengeInput(strings.TrimLeft(string(next), " \t,"))
		next = *s
		next.token()
		next.skipWhitespace()
		if next == "" || next[0] != '=' {
			break
		}
	}
	return params, nil
}

func (s *oauthChallengeInput) value() (string, error) {
	if *s == "" || (*s)[0] != '"' {
		if value := s.token(); value != "" {
			return value, nil
		}
		return "", errOAuthDiscovery
	}
	var result strings.Builder
	for i := 1; i < len(*s); i++ {
		ch := (*s)[i]
		if ch == '"' {
			*s = (*s)[i+1:]
			return result.String(), nil
		}
		if ch == '\\' && i+1 < len(*s) {
			i++
			ch = (*s)[i]
		}
		if ch < 32 && ch != '\t' || ch == 127 {
			break
		}
		result.WriteByte(ch)
	}
	return "", errOAuthDiscovery
}

type oauthMetadataFields map[string]json.RawMessage

func fetchOAuthMetadata(ctx context.Context, client *http.Client, locations []string) (oauthMetadataFields, int, error) {
	for i, endpoint := range locations {
		resp, err := oauthDiscoveryGet(ctx, client, endpoint, "application/json")
		if err != nil {
			return nil, 0, err
		}
		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone:
			resp.Body.Close()
		case http.StatusOK:
			fields, err := readOAuthMetadata(resp)
			return fields, i, err
		default:
			resp.Body.Close()
			return nil, 0, errOAuthDiscovery
		}
	}
	return nil, 0, errOAuthDiscovery
}

func readOAuthMetadata(resp *http.Response) (oauthMetadataFields, error) {
	defer resp.Body.Close()
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" || resp.ContentLength > oauthMetadataLimit {
		return nil, errOAuthDiscovery
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, oauthMetadataLimit+1))
	if err != nil || len(body) > oauthMetadataLimit || !utf8.Valid(body) {
		return nil, errOAuthDiscovery
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, errOAuthDiscovery
	}
	fields := make(oauthMetadataFields)
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil, errOAuthDiscovery
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errOAuthDiscovery
		}
		fields[name] = raw
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return nil, errOAuthDiscovery
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errOAuthDiscovery
	}
	return fields, nil
}

func (fields oauthMetadataFields) read(destinations map[string]any) error {
	for name, destination := range destinations {
		if field := fields[name]; field != nil {
			if string(field) == "null" || json.Unmarshal(field, destination) != nil {
				return errOAuthDiscovery
			}
			if values, ok := destination.(*[]string); ok && (len(*values) == 0 || slices.Contains(*values, "")) {
				return errOAuthDiscovery
			}
		}
	}
	return nil
}
