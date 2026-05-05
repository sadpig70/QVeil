// Command qveil-admission runs the QVeil PQC ValidatingAdmissionWebhook.
//
// The webhook acts as a CI/CD migration gate: it rejects new Deployments and
// Pods that expose TLS ports without enabling the QVeil PQC sidecar (or that
// are not on the operator-managed exemption list).
//
// Typical deployment:
//
//	qveil-admission \
//	    --tls-cert-file=/etc/qveil-admission/tls/tls.crt \
//	    --tls-key-file=/etc/qveil-admission/tls/tls.key \
//	    --policy-file=/etc/qveil-admission/policy/policy.yaml \
//	    --listen=:8443
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	var (
		listen     = flag.String("listen", ":8443", "address:port to listen on")
		certFile   = flag.String("tls-cert-file", "/etc/qveil-admission/tls/tls.crt", "path to TLS certificate")
		keyFile    = flag.String("tls-key-file", "/etc/qveil-admission/tls/tls.key", "path to TLS private key")
		policyFile = flag.String("policy-file", "", "path to policy YAML (optional, uses defaults if empty)")
		failOpen   = flag.Bool("fail-open", false, "if true, allow requests when policy load fails")
	)
	flag.Parse()

	policy := DefaultPolicyConfig()
	if *policyFile != "" {
		loaded, err := LoadPolicyFromFile(*policyFile)
		if err != nil {
			if !*failOpen {
				log.Fatalf("failed to load policy from %s: %v", *policyFile, err)
			}
			log.Printf("WARNING: policy load failed (%v); fail-open mode active", err)
		} else {
			policy = loaded
		}
	}

	validator := NewValidator(policy)
	server := NewServer(*listen, *certFile, *keyFile, validator)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("shutdown signal received")
		cancel()
	}()

	log.Printf("qveil-admission starting on %s (policy=%q)", *listen, *policyFile)
	if err := server.Run(ctx); err != nil {
		log.Fatalf("server exited with error: %v", err)
	}
	log.Println("qveil-admission stopped cleanly")
}
