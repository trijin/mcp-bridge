package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"mcp-bridge/internal/core"
	"mcp-bridge/internal/delivery"
	"mcp-bridge/internal/gateway"
	"mcp-bridge/internal/web"
)

const shutdownTimeout = 10 * time.Second
const streamDrainWindow = 8 * time.Second

func main() {
	if err := run(); err != nil {
		log.Printf("mcp-bridge: %s", err)
		os.Exit(1)
	}
}

func run() error {
	var operator bool
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "cimd-") {
		if os.Args[1] == "cimd-preflight" {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runIncomingCIMDPreflight(ctx, gateway.NewIncomingCIMDHTTPClient(), os.Stdout, os.Args[2:])
		}
		operator = isIncomingCIMDPinCommand(os.Args[1])
		if !operator {
			return errors.New("неизвестная команда CIMD")
		}
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	open := core.Open
	if operator {
		open = core.OpenExisting
	}
	db, err := open(startup, cfg.Core)
	cancel()
	if err != nil {
		if operator {
			return errors.New("не удалось открыть существующую базу Bridge для команды CIMD")
		}
		return errors.New("failed to open the database or apply migrations; check the database settings and encryption key")
	}
	defer db.Close()
	if operator {
		return runIncomingCIMDPinCommand(ctx, db, cfg, gateway.NewIncomingCIMDHTTPClient(), os.Stdout, os.Args[1], os.Args[2:])
	}
	return serve(ctx, cfg, db)
}

func serve(ctx context.Context, cfg config, db *core.Core) error {
	backend, err := newCoreBackend(cfg, db)
	if err != nil {
		return err
	}
	refresh := serializeCatalogRefresh(backend.Refresh)
	streams, cancelStreams := context.WithCancel(context.Background())
	defer cancelStreams()
	gatewayHandler, closeGateway := gateway.NewManagedMCPHandler(backend, cfg.PublicBaseURL)
	handler, err := newHTTPHandlerWithGateway(cfg.PublicBaseURL, backend, refresh, streams, gatewayHandler)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("failed to open the HTTP listener; check LISTEN_ADDR")
	}
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
	}
	jobs, cancelJobs := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancelJobs()
		workers.Wait()
	}()
	workers.Go(func() { runTargetChecks(jobs, db, catalogInterval, catalogTimeout, refresh) })
	workers.Go(func() { runTargetChecks(jobs, db, cfg.HealthInterval, healthTimeout, backend.CheckAvailability) })
	workers.Go(func() { delivery.New(db, backend.NetworkPolicy).Run(jobs) })
	workers.Go(func() { runIncomingDCRCleanup(jobs, db.CleanupIncomingDCRClients) })
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	log.Print("mcp-bridge: server ready")
	var serveErr error
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = errors.New("HTTP server stopped unexpectedly")
		}
	case <-ctx.Done():
		// Legacy GET streams own their MCP sessions. Let their pending calls
		// finish before cancelling the streams, within the HTTP shutdown deadline.
		drain := time.AfterFunc(streamDrainWindow, cancelStreams)
		defer drain.Stop()
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		gatewayDone := make(chan error, 1)
		go func() { gatewayDone <- closeGateway(shutdown) }()
		var shutdownErr error
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			shutdownErr = errors.New("HTTP server shutdown exceeded its deadline")
		}
		<-served
		if err := <-gatewayDone; err != nil && shutdownErr == nil {
			shutdownErr = errors.New("MCP operations shutdown exceeded its deadline")
		}
		return shutdownErr
	}
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := closeGateway(shutdown); err != nil && serveErr == nil {
		return errors.New("MCP operations shutdown exceeded its deadline")
	}
	return serveErr
}

func newCoreBackend(cfg config, db *core.Core) (gateway.CoreBackend, error) {
	var client *http.Client
	if strings.HasPrefix(cfg.PublicBaseURL, "https://") {
		client = gateway.NewIncomingCIMDHTTPClient()
	}
	return newCoreBackendWithIncomingCIMD(cfg, db, client)
}

// The HTTPS constructor and integration fixtures supply the isolated loader.
func newCoreBackendWithIncomingCIMD(cfg config, db *core.Core, client *http.Client) (gateway.CoreBackend, error) {
	backend := gateway.CoreBackend{DB: db, OutboundCIMD: newOutboundCIMD(cfg.PublicBaseURL)}
	if strings.HasPrefix(cfg.PublicBaseURL, "https://") || len(cfg.IncomingOAuthClients) != 0 || client != nil {
		var oauth *core.IncomingOAuth
		var err error
		if client != nil {
			oauth, err = db.NewIncomingOAuthWithAutoCIMD(cfg.PublicBaseURL, cfg.IncomingOAuthClients, autoIncomingCIMDLoader(client))
		} else {
			oauth, err = db.NewIncomingOAuth(cfg.PublicBaseURL, cfg.IncomingOAuthClients)
		}
		if err != nil {
			return backend, errors.New("invalid INCOMING_OAUTH_CLIENTS_JSON catalog or HTTPS PUBLIC_BASE_URL")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := oauth.CheckCIMDCatalog(ctx); err != nil {
			return backend, errors.New("invalid or conflicting incoming OAuth CIMD catalog")
		}
		if client != nil {
			if err := db.InitializeIncomingAutoCIMD(ctx); err != nil {
				return backend, fmt.Errorf("initialize incoming OAuth CIMD mode: %w", err)
			}
		}
		backend.IncomingOAuth = oauth
	}
	return backend, nil
}

func newHTTPHandler(origin string, backend gateway.CoreBackend, refresh func(context.Context, string, string) error, streams context.Context) (http.Handler, error) {
	return newHTTPHandlerWithGateway(origin, backend, refresh, streams, gateway.NewMCPHandler(backend, origin))
}

func newHTTPHandlerWithGateway(origin string, backend gateway.CoreBackend, refresh func(context.Context, string, string) error, streams context.Context, gatewayHandler http.Handler) (http.Handler, error) {
	return newHTTPHandlerWithCIMD(origin, backend, refresh, streams, gatewayHandler, gateway.NewIncomingCIMDHTTPClient())
}

func newHTTPHandlerWithCIMD(origin string, backend gateway.CoreBackend, refresh func(context.Context, string, string) error, streams context.Context, gatewayHandler http.Handler, client *http.Client) (http.Handler, error) {
	var operator web.IncomingCIMDOperator
	if backend.IncomingOAuth != nil {
		operator = incomingCIMDOperator{db: backend.DB, origin: origin, client: client, hasStaticClient: backend.IncomingOAuth.HasStaticClient}
	}
	cabinet, err := web.New(backend.DB, web.Config{PublicBaseURL: origin, Refresh: refresh,
		IncomingOAuth: backend.IncomingOAuth, IncomingCIMD: operator, UpstreamOAuth: gateway.NewUpstreamOAuthFlow(backend, origin)})
	if err != nil {
		return nil, errors.New("failed to initialize the cabinet; check PUBLIC_BASE_URL")
	}
	mux := http.NewServeMux()
	mcp := drainableMCP(streams, gatewayHandler)
	mux.Handle("/mcp", mcp)
	mux.Handle("/mcp/", mcp)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		query, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if _, err := backend.DB.Settings(query); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/", cabinet)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ServeMux can redirect paths with repeated slashes or dot segments.
		// Dispatch OAuth endpoints that need the raw path before it sees the URI.
		if isOutboundCIMDPath(r.URL.Path) || aliasedOAuthPath(r.URL, isOutboundCIMDPath) {
			backend.OutboundCIMD.ServeHTTP(w, r)
			return
		}
		if aliasedBridgeOAuthPath(r.URL) {
			if aliasedOAuthPath(r.URL, gateway.IsIncomingOAuthRegistrationPath) {
				gateway.RejectIncomingOAuthRegistrationAlias(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		switch {
		case gateway.IsIncomingOAuthEndpoint(r.URL.Path):
			gatewayHandler.ServeHTTP(w, r)
		case browserOAuthPath(r.URL.Path) || r.URL.Path == gateway.UpstreamOAuthCallbackPath || r.URL.Path == web.IncomingDCRAdminPath:
			cabinet.ServeHTTP(w, r)
		default:
			mux.ServeHTTP(w, r)
		}
	}), nil
}

func aliasedBridgeOAuthPath(u *url.URL) bool {
	return aliasedOAuthPath(u, func(path string) bool {
		return gateway.IsIncomingOAuthEndpoint(path) || browserOAuthPath(path) || path == gateway.UpstreamOAuthCallbackPath ||
			path == web.IncomingDCRAdminPath
	})
}

func aliasedOAuthPath(u *url.URL, matches func(string) bool) bool {
	escaped, clean := u.EscapedPath(), path.Clean(u.Path)
	if u.Path == escaped && u.Path == clean {
		return false
	}
	// ServeMux cleans the escaped path. A slash within an encoded segment
	// can make its redirect target differ from the cleaned decoded path.
	redirectPath, _ := url.PathUnescape(path.Clean(escaped))
	for _, candidate := range []string{u.Path, clean, redirectPath, path.Clean(redirectPath)} {
		if matches(candidate) {
			return true
		}
	}
	return false
}

func browserOAuthPath(value string) bool {
	return value == "/oauth/authorize" || value == "/oauth/authorize/continue" ||
		value == "/oauth/consent" || strings.HasPrefix(value, "/oauth/consent/")
}

func drainableMCP(streams context.Context, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handler.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(streams, cancel)
		defer stop()
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
}
