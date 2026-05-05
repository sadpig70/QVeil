// Package api provides the REST API server for the PQC dashboard.
// It serves cipher suite metrics, PQC ratio timeseries, latency data, and HNDL alerts.
package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/pqc-gateway/dashboard/collector"
)

const (
	// DefaultListenAddr is the default address the API server listens on.
	DefaultListenAddr = ":8080"
	// DefaultHndlEndpoint is the default HNDL scoring service URL.
	DefaultHndlEndpoint = "http://pqc-hndl:8001"
)

// ServerConfig holds configuration for the API server.
type ServerConfig struct {
	// ListenAddr is the address to listen on (e.g., ":8080").
	ListenAddr string
	// HndlEndpoint is the base URL of the HNDL scoring FastAPI service.
	HndlEndpoint string
	// AllowedOrigins is the list of CORS-allowed origins.
	AllowedOrigins []string
}

// DefaultServerConfig returns sensible API server defaults.
func DefaultServerConfig() *ServerConfig {
	return &ServerConfig{
		ListenAddr:     DefaultListenAddr,
		HndlEndpoint:   DefaultHndlEndpoint,
		AllowedOrigins: []string{"http://localhost:3000", "http://localhost:5173"},
	}
}

// Server is the PQC dashboard REST API server.
type Server struct {
	cfg        *ServerConfig
	aggregator *collector.CipherAggregator
	scraper    *collector.EnvoyScraper
	router     chi.Router
	httpServer *http.Server
}

// NewServer creates a new API server with the given configuration.
func NewServer(cfg *ServerConfig, aggregator *collector.CipherAggregator, scraper *collector.EnvoyScraper) *Server {
	if cfg == nil {
		cfg = DefaultServerConfig()
	}
	s := &Server{
		cfg:        cfg,
		aggregator: aggregator,
		scraper:    scraper,
	}
	s.router = s.buildRouter()
	return s
}

// buildRouter constructs the chi router with all routes and middleware.
func (s *Server) buildRouter() chi.Router {
	r := chi.NewRouter()

	// Middleware
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))
	r.Use(corsMiddleware(s.cfg.AllowedOrigins))
	r.Use(jsonContentType)

	// Routes (defined in routes.go)
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/ciphers", s.handleCiphers)
		r.Get("/pqc-ratio", s.handlePqcRatio)
		r.Get("/latency", s.handleLatency)
		r.Get("/alerts", s.handleAlerts)
		r.Get("/connections", s.handleConnections)
	})

	// Health endpoints
	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/ready", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})

	return r
}

// Start begins serving API requests. It blocks until the context is cancelled.
func (s *Server) Start(ctx context.Context) error {
	s.httpServer = &http.Server{
		Addr:         s.cfg.ListenAddr,
		Handler:      s.router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.httpServer.Shutdown(shutdownCtx)
	case err := <-errCh:
		return fmt.Errorf("API server error: %w", err)
	}
}

// Handler returns the http.Handler for use in testing.
func (s *Server) Handler() http.Handler {
	return s.router
}
