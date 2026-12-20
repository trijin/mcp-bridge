package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
)

const (
	promptPollPageLimit = 32
	promptPollByteLimit = 4 << 20
)

type promptSnapshotSource struct {
	h      *incomingHandler
	secret [sha256.Size]byte
}

func (h *incomingHandler) newPromptPoller() *promptPoller {
	source := h.newPromptSnapshotSource()
	return newPromptPoller(defaultPromptPollLimits, source.key, source.scan)
}

func (h *incomingHandler) newPromptSnapshotSource() *promptSnapshotSource {
	source := &promptSnapshotSource{h: h}
	rand.Read(source.secret[:])
	return source
}

func (s *promptSnapshotSource) key(ctx context.Context, id incomingIdentity, upstream string) (promptPollKey, error) {
	key, _, _, err := s.resolve(ctx, id, upstream, pollPrompts)
	return key, err
}

// projection resolves the entire grant once, with one network policy for all
// visible upstreams. The poller independently checks borrowed access again.
func (s *promptSnapshotSource) projection(ctx context.Context, id incomingIdentity) ([]promptPollKey, error) {
	a, err := s.h.resolve(ctx, id)
	if err != nil {
		return nil, err
	}
	var keys []promptPollKey
	var policy NetworkPolicy
	for _, u := range a.Upstreams {
		if !u.ResourcesAndPrompts {
			continue
		}
		if len(keys) == 0 {
			policy, err = s.h.backend.NetworkPolicy(ctx)
			if err != nil {
				return nil, errIncomingFeature
			}
		}
		keys = append(keys, s.generation(id.account, u, policy, pollPrompts))
	}
	slices.SortFunc(keys, func(a, b promptPollKey) int {
		return strings.Compare(a.target.upstream, b.target.upstream)
	})
	return keys, ctx.Err()
}

func (s *promptSnapshotSource) resolve(ctx context.Context, id incomingIdentity, upstream string, catalog polledCatalog,
) (promptPollKey, Upstream, NetworkPolicy, error) {
	if err := ctx.Err(); err != nil {
		return promptPollKey{}, Upstream{}, NetworkPolicy{}, err
	}
	a, err := s.h.resolve(ctx, id)
	if err != nil {
		return promptPollKey{}, Upstream{}, NetworkPolicy{}, err
	}
	for _, u := range a.Upstreams {
		if u.ID != upstream || !u.ResourcesAndPrompts {
			continue
		}
		policy, err := s.h.backend.NetworkPolicy(ctx)
		if err != nil {
			return promptPollKey{}, Upstream{}, NetworkPolicy{}, errIncomingFeature
		}
		return s.generation(id.account, u, policy, catalog), u, policy, ctx.Err()
	}
	return promptPollKey{}, Upstream{}, NetworkPolicy{}, errIncomingDenied
}

func promptPolicyRules(policy NetworkPolicy) []string {
	rules := make([]string, 0, len(policy.Allowed))
	for _, prefix := range policy.Allowed {
		rules = append(rules, prefix.Masked().String())
	}
	slices.Sort(rules)
	return slices.Compact(rules)
}

func (s *promptSnapshotSource) generation(owner string, u Upstream, policy NetworkPolicy, catalog polledCatalog) promptPollKey {
	hash := hmac.New(sha256.New, s.secret[:])
	_ = json.NewEncoder(hash).Encode(struct {
		URL, Transport                string
		AuthRevision                  uint64
		NetworkRevision               uint64
		AuthOAuth, AuthError, Private bool
		AuthExpiresAt                 int64
		AuthExpiresNanos              int
		Headers                       map[string]string
		NetworkRules                  []string
	}{
		URL: u.URL, Transport: u.Transport, AuthRevision: u.AuthRevision, AuthOAuth: u.authOAuth,
		AuthError: u.AuthError, Private: policy.AllowPrivate, NetworkRevision: policy.Revision,
		AuthExpiresAt: u.AuthExpiresAt.Unix(), AuthExpiresNanos: u.AuthExpiresAt.Nanosecond(),
		Headers: u.Headers, NetworkRules: promptPolicyRules(policy),
	})
	key := promptPollKey{target: promptTarget{owner: owner, upstream: u.ID, catalog: catalog}}
	hash.Sum(key.generation[:0])
	return key
}

func (s *promptSnapshotSource) scan(ctx context.Context, id incomingIdentity, key promptPollKey,
) (catalogPollSnapshot, <-chan struct{}, error) {
	current, upstream, policy, err := s.resolve(ctx, id, key.target.upstream, key.target.catalog)
	if err != nil || current != key {
		return catalogPollSnapshot{}, nil, errIncomingDenied
	}
	guard := func(ctx context.Context, selected Upstream) error {
		actual, _, rules, err := s.resolve(ctx, id, key.target.upstream, key.target.catalog)
		if err != nil {
			return err
		}
		if actual != key || s.generation(id.account, selected, rules, key.target.catalog) != key {
			return errIncomingDenied
		}
		return nil
	}
	expectedRules := promptPolicyRules(policy)
	client := HTTPClient(func(ctx context.Context) (NetworkPolicy, error) {
		rules, err := s.h.backend.NetworkPolicy(ctx)
		if err != nil {
			return NetworkPolicy{}, err
		}
		if rules.Revision != policy.Revision || rules.AllowPrivate != policy.AllowPrivate || !slices.Equal(promptPolicyRules(rules), expectedRules) {
			return NetworkPolicy{}, ErrNetworkPolicyDenied
		}
		return rules, nil
	})
	var refreshDone <-chan struct{}
	ctx = context.WithValue(ctx, oauthRefreshObserverKey{}, func(done <-chan struct{}) { refreshDone = done })
	var snapshot catalogPollSnapshot
	switch key.target.catalog {
	case pollPrompts:
		snapshot.prompts, err = s.scanList(ctx, id, upstream, promptFeatureList, client, guard)
	case pollResources:
		snapshot.resources, err = s.scanList(ctx, id, upstream, resourceFeatureList, client, guard)
		if err == nil {
			snapshot.templates, err = s.scanList(ctx, id, upstream, resourceTemplateFeatureList, client, guard)
		}
	default:
		return catalogPollSnapshot{}, nil, errIncomingFeature
	}
	if err != nil {
		return catalogPollSnapshot{}, refreshDone, err
	}
	if err := guard(ctx, upstream); err != nil {
		return catalogPollSnapshot{}, refreshDone, err
	}
	if err := ctx.Err(); err != nil {
		return catalogPollSnapshot{}, refreshDone, err
	}
	return snapshot, refreshDone, nil
}

func (s *promptSnapshotSource) scanList(ctx context.Context, id incomingIdentity, upstream Upstream, spec featureListSpec,
	client *http.Client, guard func(context.Context, Upstream) error,
) (featureListSnapshot, error) {
	reader := &responseReader{method: spec.method, remaining: promptPollByteLimit}
	items, err := s.h.collectFeatureListWith(ctx, ctx, id, upstream, reader, spec, promptPollPageLimit, incomingFeatureLimit, client, guard)
	if err != nil {
		return featureListSnapshot{}, err
	}
	snapshot, err := fingerprintFeatureList(ctx, items)
	reader.mu.Lock()
	snapshot.rawBytes = promptPollByteLimit - reader.remaining
	reader.mu.Unlock()
	return snapshot, err
}

func fingerprintFeatureList(ctx context.Context, items map[string]featureFields) (featureListSnapshot, error) {
	snapshot := featureListSnapshot{items: len(items)}
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	for _, alias := range slices.Sorted(maps.Keys(items)) {
		if err := ctx.Err(); err != nil {
			return featureListSnapshot{}, err
		}
		raw, err := json.Marshal(items[alias])
		if err != nil {
			return featureListSnapshot{}, err
		}
		snapshot.bytes += len(raw)
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		item, err := decodeFeatureListValue(decoder)
		if err != nil {
			return featureListSnapshot{}, err
		}
		if err := encoder.Encode(item); err != nil {
			return featureListSnapshot{}, err
		}
	}
	if snapshot.bytes+snapshot.items+2 > maxResponseSize {
		return featureListSnapshot{}, errFeatureListLimit
	}
	hash.Sum(snapshot.sum[:0])
	return snapshot, ctx.Err()
}

// Objects are sorted by the encoder. Reject duplicate keys instead of
// collapsing wire-visible values into an ambiguous object.
func decodeFeatureListValue(decoder *json.Decoder) (any, error) {
	first, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch first {
	case json.Delim('{'):
		fields := make(map[string]any)
		for decoder.More() {
			rawKey, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := rawKey.(string)
			if !ok {
				return nil, errIncomingFeature
			}
			if _, duplicate := fields[key]; duplicate {
				return nil, errIncomingFeature
			}
			value, err := decodeFeatureListValue(decoder)
			if err != nil {
				return nil, err
			}
			fields[key] = value
		}
		_, err := decoder.Token()
		return fields, err
	case json.Delim('['):
		values := make([]any, 0)
		for decoder.More() {
			value, err := decodeFeatureListValue(decoder)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err := decoder.Token()
		return values, err
	default:
		return first, nil
	}
}
