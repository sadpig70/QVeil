// Package webhook — TLS webhook server for the PQC sidecar injector.
package webhook

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const (
	// WebhookPort is the default port for the mutating admission webhook.
	WebhookPort = 9443
	// WebhookPath is the URL path for the pod mutation webhook.
	WebhookPath = "/mutate-v1-pod"
	// HealthzPath is the health check endpoint path.
	HealthzPath = "/healthz"
	// ReadyzPath is the readiness check endpoint path.
	ReadyzPath = "/readyz"
)

// WebhookServerConfig holds configuration for the webhook server.
type WebhookServerConfig struct {
	// Port is the HTTPS port to listen on.
	Port int
	// CertDir is the directory containing tls.crt and tls.key.
	CertDir string
	// InjectorConfig is passed to the SidecarInjector.
	InjectorConfig *InjectorConfig
}

// DefaultWebhookServerConfig returns sensible webhook server defaults.
func DefaultWebhookServerConfig() *WebhookServerConfig {
	return &WebhookServerConfig{
		Port:           WebhookPort,
		CertDir:        "/etc/pqc-webhook/tls",
		InjectorConfig: DefaultInjectorConfig(),
	}
}

// RegisterWebhook registers the sidecar injector webhook with the controller manager.
// The manager handles TLS, health checks, and graceful shutdown.
func RegisterWebhook(mgr manager.Manager, cfg *WebhookServerConfig) error {
	if cfg == nil {
		cfg = DefaultWebhookServerConfig()
	}

	// Register the mutating webhook handler
	hookServer := mgr.GetWebhookServer()

	// Create the injector with the manager's decoder
	decoder := admission.NewDecoder(mgr.GetScheme())
	injector := &SidecarInjector{
		Client:  mgr.GetClient(),
		Decoder: decoder,
		Config:  cfg.InjectorConfig,
	}

	hookServer.Register(WebhookPath, &webhook.Admission{Handler: injector})

	// Health check endpoints
	if err := mgr.AddHealthzCheck("webhook", healthz.Ping); err != nil {
		return fmt.Errorf("registering healthz check: %w", err)
	}
	if err := mgr.AddReadyzCheck("webhook", healthz.Ping); err != nil {
		return fmt.Errorf("registering readyz check: %w", err)
	}

	return nil
}

// StandaloneServer runs the webhook server without a controller manager.
// Useful for testing or standalone webhook deployments.
type StandaloneServer struct {
	cfg      *WebhookServerConfig
	server   *http.Server
	injector *SidecarInjector
}

// NewStandaloneServer creates a standalone webhook server.
func NewStandaloneServer(cfg *WebhookServerConfig) *StandaloneServer {
	if cfg == nil {
		cfg = DefaultWebhookServerConfig()
	}
	return &StandaloneServer{
		cfg: cfg,
		injector: &SidecarInjector{
			Config: cfg.InjectorConfig,
		},
	}
}

// Start begins serving webhook requests.
// It blocks until the context is cancelled.
func (s *StandaloneServer) Start(ctx context.Context) error {
	mux := http.NewServeMux()

	// Webhook endpoint
	mux.HandleFunc(WebhookPath, func(w http.ResponseWriter, r *http.Request) {
		req, err := admission.RequestFromContext(r.Context())
		if err != nil {
			http.Error(w, "failed to decode admission request", http.StatusBadRequest)
			return
		}
		resp := s.injector.Handle(r.Context(), req)
		if err := resp.Complete(req); err != nil {
			http.Error(w, "failed to complete response", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	})

	// Health endpoints
	mux.HandleFunc(HealthzPath, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc(ReadyzPath, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	s.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", s.cfg.Port),
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Serve with TLS
	certFile := s.cfg.CertDir + "/tls.crt"
	keyFile := s.cfg.CertDir + "/tls.key"

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.server.ListenAndServeTLS(certFile, keyFile)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			return fmt.Errorf("webhook server: %w", err)
		}
		return nil
	}
}

// MutatingWebhookConfigurationYAML returns the Kubernetes MutatingWebhookConfiguration
// YAML for this webhook. The caBundle field should be filled with the CA cert.
func MutatingWebhookConfigurationYAML(serviceName, namespace, caBundle string) string {
	return fmt.Sprintf(`apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: pqc-sidecar-injector
  labels:
    app.kubernetes.io/name: pqc-operator
webhooks:
  - name: inject.pqc.io
    admissionReviewVersions: ["v1"]
    clientConfig:
      service:
        name: %s
        namespace: %s
        path: %s
      caBundle: %s
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
        scope: "Namespaced"
    namespaceSelector:
      matchLabels:
        pqc.io/injection: enabled
    objectSelector:
      matchLabels: {}
    failurePolicy: Ignore
    sideEffects: None
    timeoutSeconds: 10
`, serviceName, namespace, WebhookPath, caBundle)
}
