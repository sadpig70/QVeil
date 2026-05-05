// Package policy implements a rule engine for PQC compliance evaluation.
//
// Supported frameworks:
//   - NIST FIPS 203 (ML-KEM): approved key sizes [512, 768, 1024]
//   - NIST FIPS 204 (ML-DSA): approved parameter sets [44, 65, 87]
//   - NIST FIPS 205 (SLH-DSA): approved parameter sets
//   - NSA CNSA 2.0: require ML-KEM-1024 or ML-KEM-768 (deadline 2030)
//   - EU NIS2: encryption in transit obligation
package policy

import (
	"fmt"
	"strings"
	"time"
)

// CipherEntry describes a cipher suite observed in the deployment.
type CipherEntry struct {
	// Name is the cipher suite identifier (e.g., "X25519Kyber768Draft00").
	Name string `json:"name"`
	// KeyExchange is the KEM algorithm used (e.g., "ML-KEM-768").
	KeyExchange string `json:"key_exchange"`
	// Signature is the digital signature algorithm (e.g., "ML-DSA-65").
	Signature string `json:"signature"`
	// ConnectionCount is the number of active connections using this cipher.
	ConnectionCount int64 `json:"connection_count"`
	// TlsVersion is the TLS version (e.g., "TLSv1.3").
	TlsVersion string `json:"tls_version"`
	// ObservedAt is when this cipher was last observed.
	ObservedAt time.Time `json:"observed_at"`
}

// PolicyResult is the evaluation result for a single compliance framework.
type PolicyResult struct {
	// FrameworkID is the identifier of the compliance framework.
	FrameworkID string `json:"framework_id"`
	// FrameworkName is the human-readable name.
	FrameworkName string `json:"framework_name"`
	// Pass indicates whether the deployment is compliant.
	Pass bool `json:"pass"`
	// Score is a 0–100 compliance score.
	Score int `json:"score"`
	// Violations lists the specific violations found.
	Violations []string `json:"violations,omitempty"`
	// Evidence lists the cipher entries that were evaluated.
	Evidence []string `json:"evidence,omitempty"`
	// Notes contains informational messages (e.g., deadlines).
	Notes []string `json:"notes,omitempty"`
	// EvaluatedAt is when this evaluation was performed.
	EvaluatedAt time.Time `json:"evaluated_at"`
}

// ComplianceReport is the complete compliance evaluation for all frameworks.
type ComplianceReport struct {
	// InventoryTimestamp is when the cipher inventory was collected.
	InventoryTimestamp time.Time `json:"inventory_timestamp"`
	// TotalConnections is the total number of connections in the inventory.
	TotalConnections int64 `json:"total_connections"`
	// Results maps framework ID to its evaluation result.
	Results map[string]*PolicyResult `json:"results"`
	// OverallPass is true only if all frameworks pass.
	OverallPass bool `json:"overall_pass"`
}

// Evaluator orchestrates compliance evaluation across multiple frameworks.
type Evaluator struct {
	frameworks []Framework
}

// Framework is the interface that all compliance rule sets implement.
type Framework interface {
	// ID returns the framework identifier.
	ID() string
	// Name returns the human-readable framework name.
	Name() string
	// Evaluate checks the cipher inventory against the framework rules.
	Evaluate(inventory []CipherEntry) *PolicyResult
}

// NewEvaluator creates an Evaluator with all supported compliance frameworks.
func NewEvaluator() *Evaluator {
	return &Evaluator{
		frameworks: []Framework{
			&FIPS203Rule{},
			&FIPS204Rule{},
			&FIPS205Rule{},
			&CNSA20Rule{},
			&NIS2Rule{},
		},
	}
}

// Evaluate runs all frameworks against the cipher inventory.
func (e *Evaluator) Evaluate(inventory []CipherEntry) *ComplianceReport {
	var totalConns int64
	for _, c := range inventory {
		totalConns += c.ConnectionCount
	}

	results := make(map[string]*PolicyResult, len(e.frameworks))
	overallPass := true

	for _, fw := range e.frameworks {
		result := fw.Evaluate(inventory)
		results[fw.ID()] = result
		if !result.Pass {
			overallPass = false
		}
	}

	return &ComplianceReport{
		InventoryTimestamp: time.Now(),
		TotalConnections:   totalConns,
		Results:            results,
		OverallPass:        overallPass,
	}
}

// EvaluateFramework evaluates a single named framework.
func (e *Evaluator) EvaluateFramework(id string, inventory []CipherEntry) (*PolicyResult, error) {
	for _, fw := range e.frameworks {
		if fw.ID() == id {
			return fw.Evaluate(inventory), nil
		}
	}
	return nil, fmt.Errorf("unknown framework %q", id)
}

// ─── Helper Functions ─────────────────────────────────────────────────────────

// containsPqcKem returns true if any cipher entry uses a PQC KEM.
func containsPqcKem(inventory []CipherEntry) bool {
	for _, c := range inventory {
		if isPqcKem(c.KeyExchange) || isPqcKem(c.Name) {
			return true
		}
	}
	return false
}

// allConnectionsPqc returns true if all connections use PQC.
func allConnectionsPqc(inventory []CipherEntry) bool {
	if len(inventory) == 0 {
		return false
	}
	for _, c := range inventory {
		if !isPqcKem(c.KeyExchange) && !isPqcKem(c.Name) {
			return false
		}
	}
	return true
}

// isPqcKem returns true if the algorithm name is a known PQC KEM.
func isPqcKem(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "kyber") ||
		strings.Contains(lower, "mlkem") ||
		strings.Contains(lower, "ml-kem") ||
		strings.Contains(lower, "x25519kyber") ||
		strings.Contains(lower, "pqc")
}

// isMlKem768OrHigher returns true if the KEM is ML-KEM-768 or ML-KEM-1024.
func isMlKem768OrHigher(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "768") || strings.Contains(lower, "1024")
}

// isPqcSignature returns true if the algorithm is a PQC signature scheme.
func isPqcSignature(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "dilithium") ||
		strings.Contains(lower, "mldsa") ||
		strings.Contains(lower, "ml-dsa") ||
		strings.Contains(lower, "falcon") ||
		strings.Contains(lower, "sphincs") ||
		strings.Contains(lower, "slh-dsa")
}

// evidence builds a list of evidence strings from the cipher inventory.
func evidence(inventory []CipherEntry) []string {
	ev := make([]string, 0, len(inventory))
	for _, c := range inventory {
		ev = append(ev, fmt.Sprintf("%s: %d connections (KEM: %s, Sig: %s, TLS: %s)",
			c.Name, c.ConnectionCount, c.KeyExchange, c.Signature, c.TlsVersion))
	}
	return ev
}

// Evidence is the exported version of evidence for use by rule packages.
func Evidence(inventory []CipherEntry) []string {
	return evidence(inventory)
}
