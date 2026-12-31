package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	resourceUpdatedMethod        = "notifications/resources/updated"
	subscriptionACKMethod        = "notifications/subscriptions/acknowledged"
	resourcePushEventLimit       = 64 << 10
	resourcePushLimit            = 16
	resourcePushPerAccount       = 2
	resourcePushTargets          = 128
	resourcePushCheckLimit       = 4
	resourcePushOperationTimeout = 10 * time.Second
)

type resourceSubscriptionTarget struct{ account, upstream string }

type resourceSubscriptionBinding struct {
	target resourceSubscriptionTarget
	uri    string
}

type resourceSubscriptions struct {
	mu                sync.Mutex
	active, checking  int
	accounts          map[string]int
	checks            map[string]bool
	attached          map[resourceSubscriptionBinding]bool
	targets           map[resourceSubscriptionTarget]time.Time
	drained           chan struct{}
	next              time.Time
	interval, spacing time.Duration
}

func newResourceSubscriptions() resourceSubscriptions {
	return resourceSubscriptions{
		accounts: make(map[string]int), checks: make(map[string]bool),
		attached: make(map[resourceSubscriptionBinding]bool),
		targets:  make(map[resourceSubscriptionTarget]time.Time),
		interval: 30 * time.Second, spacing: 250 * time.Millisecond,
	}
}

func (s *resourceSubscriptions) reserve(binding resourceSubscriptionBinding) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	account := binding.target.account
	if s.active >= resourcePushLimit || s.accounts[account] >= resourcePushPerAccount || s.attached[binding] {
		return false
	}
	s.active++
	if s.active == 1 {
		s.drained = make(chan struct{})
	}
	s.accounts[account]++
	s.attached[binding] = true
	return true
}

func (s *resourceSubscriptions) release(binding resourceSubscriptionBinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.active == 0 {
		close(s.drained)
	}
	account := binding.target.account
	delete(s.attached, binding)
	s.accounts[account]--
	if s.accounts[account] == 0 {
		delete(s.accounts, account)
	}
}

func (s *resourceSubscriptions) wait(ctx context.Context) error {
	s.mu.Lock()
	if s.active == 0 {
		s.mu.Unlock()
		return nil
	}
	drained := s.drained
	s.mu.Unlock()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *resourceSubscriptions) start(key resourceSubscriptionTarget) (func(), bool) {
	return s.startCheck(key, true)
}

func (s *resourceSubscriptions) startCheck(key resourceSubscriptionTarget, applyCooldown bool) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.checking >= resourcePushCheckLimit || s.checks[key.account] || now.Before(s.next) || applyCooldown && now.Before(s.targets[key]) {
		return nil, false
	}
	if applyCooldown {
		for target, until := range s.targets {
			if !now.Before(until) {
				delete(s.targets, target)
			}
		}
		if len(s.targets) >= resourcePushTargets {
			return nil, false
		}
		s.targets[key] = now.Add(s.interval)
	}
	s.next = now.Add(s.spacing)
	s.checks[key.account] = true
	s.checking++
	return func() {
		s.mu.Lock()
		delete(s.checks, key.account)
		s.checking--
		s.mu.Unlock()
	}, true
}

type resourceSubscription struct {
	h            *incomingHandler
	source       *promptSnapshotSource
	id           incomingIdentity
	key          promptPollKey
	upstream     Upstream
	policy       NetworkPolicy
	alias, uri   string
	ctx          context.Context
	cancel       context.CancelFunc
	session      *mcp.ClientSession
	stateful     *statefulResourcePush
	legacy       *legacyResourcePush
	push         *resourcePush
	started      bool
	endAdmission func()
	closeOnce    sync.Once
	closed       chan struct{}
	options      resourceSubscriptionOptions
}

type resourceSubscriptionOptions struct {
	statefulInbound bool
	legacyInbound   bool
	allowed         func() bool
	update          func()
}

func requireResourceSubscription(ctx context.Context, uri string) error {
	watch, _ := ctx.Value(catalogWatchKey{}).(*catalogWatch)
	if watch == nil || watch.resource == nil || watch.resource.alias != uri {
		return errIncomingDenied
	}
	return nil
}

func (h *incomingHandler) attachResourceSubscription(ctx, admission context.Context, id incomingIdentity, alias string) *resourceSubscription {
	return h.openResourceSubscription(ctx, admission, id, alias, resourceSubscriptionOptions{})
}

func (h *incomingHandler) openResourceSubscription(ctx, admission context.Context, id incomingIdentity, alias string, options resourceSubscriptionOptions) *resourceSubscription {
	if len(alias) > 4096 || admission.Err() != nil {
		return nil
	}
	read, stop := context.WithTimeout(admission, catalogReadTimeout)
	defer stop()
	access, err := h.resolve(read, id)
	if err != nil {
		return nil
	}
	u, uri, err := incomingFeatureUpstream(access, alias, false)
	if err != nil {
		return nil
	}
	if u.authOAuth {
		if !u.authOAuthStatic || u.Transport != "streamable" || options.statefulInbound || options.legacyInbound {
			return nil
		}
	} else if u.AuthError {
		return nil
	}
	policy, err := h.backend.NetworkPolicy(read)
	if err != nil || !h.resourceSubscriptions.reserve(resourceSubscriptionBinding{resourceSubscriptionTarget{id.account, u.ID}, uri}) {
		return nil
	}
	lifetime, cancel := context.WithCancel(ctx)
	sub := &resourceSubscription{
		h: h, source: h.newPromptSnapshotSource(), id: id, upstream: u, policy: policy,
		alias: alias, uri: uri, ctx: lifetime, cancel: cancel, options: options,
	}
	finish, ok := h.resourceSubscriptions.start(sub.target())
	if !ok {
		sub.close()
		return nil
	}
	sub.endAdmission = sync.OnceFunc(finish)
	if u.authOAuth && sub.prepareOAuth(admission) != nil {
		sub.close()
		return nil
	}
	sub.key = sub.source.generation(id.account, sub.upstream, policy, pollResources)
	if err := sub.attach(admission); err != nil {
		sub.close()
		return nil
	}
	return sub
}

func (s *resourceSubscription) prepareOAuth(admission context.Context) error {
	before := s.upstream
	check := func(ctx context.Context) (Upstream, error) {
		if admission.Err() != nil || s.ctx.Err() != nil {
			return Upstream{}, errIncomingDenied
		}
		_, actual, policy, err := s.source.resolve(ctx, s.id, before.ID, pollResources)
		if err != nil || !actual.authOAuthStatic || actual.AuthRevision != before.AuthRevision ||
			actual.URL != before.URL || actual.Transport != before.Transport ||
			!sameResourceNetworkPolicy(policy, s.policy) || admission.Err() != nil || s.ctx.Err() != nil {
			return Upstream{}, errIncomingDenied
		}
		return actual, nil
	}
	scope := oauthRefreshScope(func(ctx context.Context) error {
		read, cancel := context.WithTimeout(ctx, catalogReadTimeout)
		defer cancel()
		_, err := check(read)
		return err
	})
	prepared, err := s.h.prepareUpstream(context.WithValue(admission, oauthRefreshScopeKey{}, scope), s.id, before)
	if err != nil || prepared.AuthError || !prepared.authOAuthStatic {
		return errIncomingDenied
	}
	read, cancel := context.WithTimeout(admission, catalogReadTimeout)
	defer cancel()
	actual, err := check(read)
	if err != nil || s.source.generation(s.id.account, actual, s.policy, pollResources) !=
		s.source.generation(s.id.account, prepared, s.policy, pollResources) {
		return errIncomingDenied
	}
	s.upstream = prepared
	return nil
}

func (s *resourceSubscription) target() resourceSubscriptionTarget {
	return resourceSubscriptionTarget{s.id.account, s.upstream.ID}
}

func (s *resourceSubscription) binding() resourceSubscriptionBinding {
	return resourceSubscriptionBinding{s.target(), s.uri}
}

func (s *resourceSubscription) guard(ctx context.Context, u Upstream) error {
	if s.ctx.Err() != nil {
		return errIncomingDenied
	}
	return s.guardScope(ctx, u)
}

func (s *resourceSubscription) guardScope(ctx context.Context, u Upstream) error {
	if s.options.allowed != nil && !s.options.allowed() {
		return errIncomingDenied
	}
	return s.guardAccess(ctx, u)
}

func (s *resourceSubscription) guardAccess(ctx context.Context, u Upstream) error {
	if !u.AuthExpiresAt.IsZero() && !time.Now().Before(u.AuthExpiresAt) {
		return errIncomingDenied
	}
	actual, latest, policy, err := s.source.resolve(ctx, s.id, s.upstream.ID, pollResources)
	if err != nil || actual != s.key || latest.authOAuthStatic != u.authOAuthStatic ||
		s.source.generation(s.id.account, u, policy, pollResources) != s.key {
		return errIncomingDenied
	}
	return ctx.Err()
}

func sameResourceNetworkPolicy(a, b NetworkPolicy) bool {
	return a.Revision == b.Revision && a.AllowPrivate == b.AllowPrivate &&
		slices.Equal(promptPolicyRules(a), promptPolicyRules(b))
}

func (s *resourceSubscription) verify(ctx context.Context) error {
	read, cancel := context.WithTimeout(ctx, catalogReadTimeout)
	defer cancel()
	return s.guard(read, s.upstream)
}

func (s *resourceSubscription) httpClient() *http.Client {
	return s.resourceHTTPClient(false)
}

func (s *resourceSubscription) resourceHTTPClient(separateRequests bool) *http.Client {
	return s.resourceHTTPClientWithScope(separateRequests, s.guardScope)
}

func (s *resourceSubscription) resourceHTTPClientWithScope(separateRequests bool, scope func(context.Context, Upstream) error) *http.Client {
	verify := func(ctx context.Context) error {
		if !separateRequests && s.ctx.Err() != nil {
			return errIncomingDenied
		}
		read, cancel := context.WithTimeout(ctx, catalogReadTimeout)
		defer cancel()
		return scope(read, s.upstream)
	}
	client := HTTPClient(func(ctx context.Context) (NetworkPolicy, error) {
		if err := verify(ctx); err != nil {
			return NetworkPolicy{}, err
		}
		policy, err := s.h.backend.NetworkPolicy(ctx)
		if err != nil || !sameResourceNetworkPolicy(policy, s.policy) {
			return NetworkPolicy{}, ErrNetworkPolicyDenied
		}
		return policy, nil
	})
	base := client.Transport
	if s.upstream.authOAuth {
		if parent, ok := s.h.client.Transport.(*http.Transport); ok {
			base.(*http.Transport).TLSClientConfig = parent.TLSClientConfig.Clone()
		}
	}
	// The legacy adapter already admits its own requests after TCP/TLS.
	checkDispatch := s.upstream.authOAuth || (s.options.statefulInbound || s.options.legacyInbound) && s.upstream.Transport != "sse"
	client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if err := verify(r.Context()); err != nil {
			return nil, err
		}
		if separateRequests && !checkDispatch {
			return base.RoundTrip(r)
		}
		ctx, cancel := context.WithCancel(r.Context())
		var stop func() bool
		if !separateRequests {
			stop = context.AfterFunc(s.ctx, cancel)
		}
		if checkDispatch {
			ctx = resourceDispatchContext(ctx, cancel, verify)
		}
		closeRequest := func() {
			if stop != nil {
				stop()
			}
			cancel()
		}
		res, err := base.RoundTrip(r.Clone(ctx))
		if err != nil {
			closeRequest()
			return nil, err
		}
		res.Body = resourceResponseBody{ReadCloser: res.Body, stop: closeRequest}
		return res, nil
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

func resourceDispatchContext(ctx context.Context, cancel context.CancelFunc, verify func(context.Context) error) context.Context {
	// This transport disables keep-alives. Check after TCP/TLS and before
	// HTTP writes, without interrupting an already dispatched RPC on revoke.
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if err := verify(ctx); err != nil || ctx.Err() != nil {
			cancel()
			_ = info.Conn.Close()
		}
	}})
}

type resourceResponseBody struct {
	io.ReadCloser
	stop func()
}

func (b resourceResponseBody) Close() error {
	b.stop()
	return b.ReadCloser.Close()
}

func (s *resourceSubscription) listed(ctx context.Context, client *http.Client) error {
	read, cancel := context.WithTimeout(ctx, resourcePushOperationTimeout)
	defer cancel()
	if s.legacy != nil {
		return s.legacy.listed(read)
	}
	responses := &responseReader{method: resourceFeatureList.method, remaining: promptPollByteLimit, noRedirect: true}
	var items map[string]featureFields
	var err error
	if s.stateful != nil {
		responses.protocolVersion = statefulResourcePushVersion
	} else if s.upstream.authOAuth || s.options.statefulInbound || s.options.legacyInbound {
		responses.protocolVersion = incomingStatelessVersion
	}
	if s.upstream.authOAuth {
		// The open listen and every membership check use the same credentials.
		responses.statelessOnly = true
		items, err = collectPreparedFeatureList(read, s.upstream, responses, resourceFeatureList, promptPollPageLimit,
			incomingFeatureLimit, client, func() error { return s.guard(read, s.upstream) })
	} else {
		items, err = s.h.collectFeatureListWith(read, read, s.id, s.upstream, responses,
			resourceFeatureList, promptPollPageLimit, incomingFeatureLimit, client, s.guard)
	}
	if err != nil || items[s.alias] == nil {
		return errIncomingDenied
	}
	return s.verify(read)
}

func (s *resourceSubscription) attach(admission context.Context) error {
	if s.upstream.Transport == "sse" {
		return s.attachLegacy(admission)
	}
	client := s.httpClient()
	push := s.newPush()
	s.push = push
	mc := mcp.NewClient(implementation, &mcp.ClientOptions{
		Logger: slog.New(slog.DiscardHandler), Capabilities: &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	mc.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == catalogListenMethod {
				defer close(push.done)
			}
			return next(ctx, method, req)
		}
	})
	discover, stopDiscover := context.WithTimeout(admission, resourcePushOperationTimeout)
	cs, err := openSessionWithTransport(discover, client, s.upstream, mc,
		&mcp.ClientSessionOptions{ProtocolVersion: incomingStatelessVersion}, false, nil, push)
	stopDiscover()
	if err != nil {
		if s.upstream.authOAuth {
			return err
		}
		return s.attachStateful(admission, client)
	}
	s.session = cs
	init := cs.InitializeResult()
	if init == nil || init.ProtocolVersion != incomingStatelessVersion || init.Capabilities == nil ||
		init.Capabilities.Resources == nil || !init.Capabilities.Resources.Subscribe {
		return errIncomingCapability
	}
	if err := s.listed(admission, client); err != nil {
		return err
	}
	if err := cs.Subscribe(admission, &mcp.SubscribeParams{URI: s.uri}); err != nil {
		return err
	}
	s.started = true
	wait, cancel := context.WithTimeout(admission, resourcePushOperationTimeout)
	defer cancel()
	select {
	case <-s.push.ack:
	case <-s.push.done:
		return errIncomingFeature
	case <-wait.Done():
		return wait.Err()
	}
	return s.confirm(admission)
}

func (s *resourceSubscription) newPush() *resourcePush {
	return &resourcePush{uri: s.uri, ack: make(chan struct{}), done: make(chan struct{}), pending: make(chan struct{}, 1), update: s.options.update}
}

func (s *resourceSubscription) confirmAdmission(ctx context.Context) error {
	if err := s.confirm(ctx); err != nil {
		return err
	}
	if err := s.listed(ctx, s.httpClient()); err != nil {
		return err
	}
	return s.confirm(ctx)
}

func (s *resourceSubscription) confirm(ctx context.Context) error {
	if err := s.verify(ctx); err != nil {
		return err
	}
	if s.push.ended() {
		return errIncomingFeature
	}
	return nil
}

func (s *resourceSubscription) poll(ctx context.Context, send func() (bool, error)) error {
	if err := s.confirm(ctx); err != nil {
		return err
	}
	if len(s.push.pending) == 0 {
		return nil
	}
	finish, ok := s.h.resourceSubscriptions.start(s.target())
	if !ok {
		return nil
	}
	defer finish()
	<-s.push.pending
	if err := s.listed(ctx, s.httpClient()); err != nil {
		return err
	}
	if err := s.confirm(ctx); err != nil {
		return err
	}
	sent, err := send()
	if err == nil && !sent {
		s.push.invalidate()
	}
	return err
}

func (s *resourceSubscription) beginClose() {
	s.closeOnce.Do(func() {
		if s.stateful != nil || s.legacy != nil {
			if s.endAdmission != nil {
				s.endAdmission()
			}
			s.closed = make(chan struct{})
			go func() {
				defer close(s.closed)
				defer s.h.resourceSubscriptions.release(s.binding())
				defer s.cancel()
				if s.legacy != nil {
					s.legacy.close(s.started)
				} else {
					s.stateful.close(s.session, s.started)
				}
			}()
			return
		}
		s.cancel()
		if s.endAdmission != nil {
			s.endAdmission()
		}
		s.closed = make(chan struct{})
		if s.session == nil {
			s.h.resourceSubscriptions.release(s.binding())
			close(s.closed)
			return
		}
		go func() {
			defer close(s.closed)
			defer s.h.resourceSubscriptions.release(s.binding())
			if s.started {
				_ = s.session.Unsubscribe(s.ctx, &mcp.UnsubscribeParams{URI: s.uri})
			}
			_ = s.session.Close()
			if s.started {
				<-s.push.done
			}
		}()
	})
}

func (s *resourceSubscription) close() {
	s.beginClose()
	deadline := time.NewTimer(catalogWriteTimeout)
	defer deadline.Stop()
	select {
	case <-s.closed:
	case <-deadline.C:
		// The outstanding cleanup still owns its push slot. Shutdown
		// joins it within the application's shutdown context.
	}
}

// push observes ordered JSON-RPC messages before the SDK dispatches callbacks.
// The only producer of pending invalidations is this dedicated connection.
type resourcePush struct {
	uri       string
	ack, done chan struct{}
	pending   chan struct{}
	mu        sync.Mutex
	id        []byte
	acked     bool
	terminal  atomic.Bool
	update    func()
}

func (p *resourcePush) ended() bool {
	if p.terminal.Load() {
		return true
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

type resourcePushTransport struct {
	mcp.Transport
	push *resourcePush
}

func (t resourcePushTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &resourcePushConnection{Connection: c, push: t.push}, nil
}

type resourcePushConnection struct {
	mcp.Connection
	push *resourcePush
}

func (c *resourcePushConnection) Write(ctx context.Context, message jsonrpc.Message) error {
	req, ok := message.(*jsonrpc.Request)
	if !ok {
		return errUpstream
	}
	switch req.Method {
	case "server/discover":
	case catalogListenMethod:
		id, err := json.Marshal(req.ID.Raw())
		if !req.IsCall() || err != nil || !stableCompletionID(id) {
			return errUpstream
		}
		c.push.mu.Lock()
		if c.push.id != nil {
			c.push.mu.Unlock()
			return errUpstream
		}
		c.push.id = id
		c.push.mu.Unlock()
	case "notifications/cancelled":
		// In HTTP cancel the owned SSE request instead.
		return nil
	default:
		return errUpstream
	}
	return c.Connection.Write(ctx, message)
}

func (c *resourcePushConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		message, err := c.Connection.Read(ctx)
		if err != nil {
			c.push.terminal.Store(true)
			return nil, err
		}
		req, ok := message.(*jsonrpc.Request)
		if !ok {
			if response, ok := message.(*jsonrpc.Response); ok {
				id, _ := json.Marshal(response.ID.Raw())
				c.push.mu.Lock()
				matched := c.push.id != nil && bytes.Equal(id, c.push.id)
				c.push.mu.Unlock()
				if matched {
					c.push.terminal.Store(true)
				}
			}
			return message, nil
		}
		if req.IsCall() {
			c.push.terminal.Store(true)
			return nil, errUpstream
		}
		if err := c.push.receive(req); err != nil {
			c.push.terminal.Store(true)
			return nil, err
		}
	}
}

func (p *resourcePush) receive(req *jsonrpc.Request) error {
	if req.Method != subscriptionACKMethod && req.Method != resourceUpdatedMethod {
		return nil
	}
	params := exactFeatureObject(req.Params)
	meta := exactFeatureObject(params["_meta"])
	p.mu.Lock()
	defer p.mu.Unlock()
	matched := p.id != nil && bytes.Equal(bytes.TrimSpace(meta[mcp.MetaKeySubscriptionID]), p.id)
	if req.Method == subscriptionACKMethod {
		if p.acked || !matched {
			return errUpstream
		}
		filter := exactFeatureObject(params["notifications"])
		var uris []string
		if json.Unmarshal(filter["resourceSubscriptions"], &uris) != nil ||
			len(uris) != 1 || uris[0] != p.uri {
			return errUpstream
		}
		for name, value := range filter {
			switch name {
			case "resourceSubscriptions":
			case "toolsListChanged", "promptsListChanged", "resourcesListChanged":
				if !bytes.Equal(bytes.TrimSpace(value), []byte("false")) {
					return errUpstream
				}
			default:
				return errUpstream
			}
		}
		p.acked = true
		close(p.ack)
		return nil
	}
	if !p.acked || !matched || params.string("uri") != p.uri {
		return nil
	}
	p.invalidate()
	return nil
}

func (p *resourcePush) invalidate() {
	if p.update != nil {
		p.update()
		return
	}
	select {
	case p.pending <- struct{}{}:
	default:
	}
}
