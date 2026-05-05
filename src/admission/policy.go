// Package main — Policy / exemption configuration.
package main

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"sigs.k8s.io/yaml"
)

// PolicyConfig is loaded from the qveil-admission ConfigMap.
//
// YAML form:
//
//	allowedNamespaces:
//	  - qveil-system
//	  - kube-system
//	exemptLabels:
//	  pqc.io/migration-deferred: "true"
//	exemptDeprecatedServices:
//	  - legacy-billing
//	  - mainframe-bridge
//	additionalTLSPorts:
//	  - 4443
//	  - 7443
type PolicyConfig struct {
	// AllowedNamespaces are namespaces whose workloads bypass the gate
	// regardless of port/annotation state. System namespaces should be here.
	AllowedNamespaces []string `json:"allowedNamespaces,omitempty"`

	// ExemptLabels — if a workload carries any of these label key=value pairs,
	// the gate is waived. Used for declared, in-progress migrations.
	ExemptLabels map[string]string `json:"exemptLabels,omitempty"`

	// ExemptDeprecatedServices is a list of pod/owner name prefixes that are
	// permanently exempt because they are scheduled for retirement.
	ExemptDeprecatedServices []string `json:"exemptDeprecatedServices,omitempty"`

	// AdditionalTLSPorts extends the built-in CommonTLSPorts list.
	AdditionalTLSPorts []int32 `json:"additionalTLSPorts,omitempty"`

	// RequireExemptReason — when true, the pqc.io/exempt annotation must
	// be paired with pqc.io/exempt-reason.
	RequireExemptReason bool `json:"requireExemptReason,omitempty"`

	mu              sync.RWMutex
	mergedPortCache map[int32]struct{}
}

// DefaultPolicyConfig returns a sensible production default.
//
// System namespaces and well-known operator components are always allowed
// because they are managed out-of-band by cluster operators.
func DefaultPolicyConfig() *PolicyConfig {
	return &PolicyConfig{
		AllowedNamespaces: []string{
			"qveil-system",
			"kube-system",
			"kube-public",
			"kube-node-lease",
			"cert-manager",
			"ingress-nginx",
			"istio-system",
			"linkerd",
		},
		ExemptLabels: map[string]string{
			"pqc.io/migration-deferred": "true",
		},
		ExemptDeprecatedServices: []string{},
		AdditionalTLSPorts:       []int32{},
		RequireExemptReason:      true,
	}
}

// LoadPolicyFromFile parses YAML/JSON policy configuration from disk.
func LoadPolicyFromFile(path string) (*PolicyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	p := DefaultPolicyConfig()
	if err := yaml.Unmarshal(data, p); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}
	return p, nil
}

// IsNamespaceAllowed returns true when ns is in the system allowlist.
func (p *PolicyConfig) IsNamespaceAllowed(ns string) bool {
	for _, allowed := range p.AllowedNamespaces {
		if allowed == ns {
			return true
		}
	}
	return false
}

// IsObjectExempt returns true if the workload satisfies any exemption rule:
//
//   - the namespace is on the allowlist
//   - the workload has any of the policy's exempt labels
//   - the workload's name has a deprecated-service prefix
//   - the workload carries the pqc.io/exempt annotation (with reason if required)
func (p *PolicyConfig) IsObjectExempt(namespace string, labels, annotations map[string]string) bool {
	if p.IsNamespaceAllowed(namespace) {
		return true
	}
	for k, v := range p.ExemptLabels {
		if got, ok := labels[k]; ok && got == v {
			return true
		}
	}
	if v, ok := annotations[AnnotationExempt]; ok && strings.EqualFold(v, "true") {
		if !p.RequireExemptReason {
			return true
		}
		if reason, hasReason := annotations[AnnotationExemptReason]; hasReason && strings.TrimSpace(reason) != "" {
			return true
		}
	}
	return false
}

// IsDeprecatedName returns true when the supplied workload name matches
// any deprecated-service prefix.
func (p *PolicyConfig) IsDeprecatedName(name string) bool {
	for _, prefix := range p.ExemptDeprecatedServices {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// MergedTLSPorts returns the union of the built-in CommonTLSPorts and any
// additional ports from policy.
func (p *PolicyConfig) MergedTLSPorts() map[int32]struct{} {
	p.mu.RLock()
	if p.mergedPortCache != nil {
		defer p.mu.RUnlock()
		return p.mergedPortCache
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	merged := make(map[int32]struct{}, len(CommonTLSPorts)+len(p.AdditionalTLSPorts))
	for k, v := range CommonTLSPorts {
		merged[k] = v
	}
	for _, port := range p.AdditionalTLSPorts {
		merged[port] = struct{}{}
	}
	p.mergedPortCache = merged
	return merged
}
