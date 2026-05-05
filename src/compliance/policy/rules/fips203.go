// Package rules implements NIST FIPS 203, 204, 205 and NSA CNSA 2.0 compliance rules.
package rules

import (
	"fmt"
	"strings"
	"time"

	"github.com/pqc-gateway/compliance/policy"
)

// ─── FIPS 203 (ML-KEM) ────────────────────────────────────────────────────────

// FIPS203Rule evaluates compliance with NIST FIPS 203 (ML-KEM).
// Approved key sizes: ML-KEM-512, ML-KEM-768, ML-KEM-1024.
// References: https://csrc.nist.gov/pubs/fips/203/final
type FIPS203Rule struct{}

func (r *FIPS203Rule) ID() string   { return "FIPS-203" }
func (r *FIPS203Rule) Name() string { return "NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard" }

func (r *FIPS203Rule) Evaluate(inventory []policy.CipherEntry) *policy.PolicyResult {
	result := &policy.PolicyResult{
		FrameworkID:   r.ID(),
		FrameworkName: r.Name(),
		EvaluatedAt:   time.Now(),
	}

	approvedKEMs := map[string]bool{
		"ML-KEM-512":  true,
		"ML-KEM-768":  true,
		"ML-KEM-1024": true,
		// Draft identifiers used in early implementations
		"X25519Kyber768Draft00": true,
		"kyber512":              true,
		"kyber768":              true,
		"kyber1024":             true,
	}

	var unapprovedCiphers []string
	var approvedCount int
	totalCount := len(inventory)

	for _, c := range inventory {
		kem := c.KeyExchange
		if kem == "" {
			kem = c.Name
		}
		kemLower := strings.ToLower(kem)

		isApproved := false
		for approved := range approvedKEMs {
			if strings.Contains(kemLower, strings.ToLower(approved)) ||
				kem == approved {
				isApproved = true
				break
			}
		}

		// Also pass if it uses a hybrid mode containing an approved KEM
		if !isApproved && strings.Contains(kemLower, "kyber") {
			isApproved = true
		}
		if !isApproved && strings.Contains(kemLower, "mlkem") {
			isApproved = true
		}

		if isApproved {
			approvedCount++
		} else {
			unapprovedCiphers = append(unapprovedCiphers,
				fmt.Sprintf("Non-approved KEM %q in cipher %q (%d connections)",
					c.KeyExchange, c.Name, c.ConnectionCount))
		}
	}

	result.Evidence = policy.Evidence(inventory)

	if totalCount == 0 {
		result.Pass = false
		result.Score = 0
		result.Violations = []string{"No cipher inventory available — cannot verify FIPS 203 compliance"}
		return result
	}

	if len(unapprovedCiphers) == 0 {
		result.Pass = true
		result.Score = 100
	} else {
		result.Pass = false
		result.Score = int(float64(approvedCount) / float64(totalCount) * 100)
		result.Violations = unapprovedCiphers
	}

	result.Notes = []string{
		"FIPS 203 approves ML-KEM-512 (security level 1), ML-KEM-768 (level 3), ML-KEM-1024 (level 5)",
		"Hybrid X25519+ML-KEM-768 (RFC 9258) is considered compliant for transition period",
	}
	return result
}

// ─── FIPS 204 (ML-DSA) ────────────────────────────────────────────────────────

// FIPS204Rule evaluates compliance with NIST FIPS 204 (ML-DSA).
// Approved parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87.
type FIPS204Rule struct{}

func (r *FIPS204Rule) ID() string   { return "FIPS-204" }
func (r *FIPS204Rule) Name() string { return "NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard" }

func (r *FIPS204Rule) Evaluate(inventory []policy.CipherEntry) *policy.PolicyResult {
	result := &policy.PolicyResult{
		FrameworkID:   r.ID(),
		FrameworkName: r.Name(),
		EvaluatedAt:   time.Now(),
	}

	approvedDSA := map[string]bool{
		"ML-DSA-44":   true,
		"ML-DSA-65":   true,
		"ML-DSA-87":   true,
		"dilithium2":  true,
		"dilithium3":  true,
		"dilithium5":  true,
		"mldsa44":     true,
		"mldsa65":     true,
		"mldsa87":     true,
	}

	var violations []string
	var approvedSigCount int

	for _, c := range inventory {
		sig := c.Signature
		if sig == "" {
			// If no signature algorithm specified, check if cipher name implies PQC sig
			if isPqcSigCipher(c.Name) {
				approvedSigCount++
				continue
			}
			// Classical sig algorithms are noted but not necessarily violations
			// unless we're in pqc_only mode
			continue
		}

		sigLower := strings.ToLower(sig)
		isApproved := false
		for approved := range approvedDSA {
			if strings.Contains(sigLower, strings.ToLower(approved)) {
				isApproved = true
				break
			}
		}

		if isApproved {
			approvedSigCount++
		} else {
			violations = append(violations,
				fmt.Sprintf("Non-approved signature algorithm %q in cipher %q", sig, c.Name))
		}
	}

	result.Evidence = policy.Evidence(inventory)

	if len(violations) == 0 {
		result.Pass = true
		result.Score = 100
		result.Notes = []string{
			"FIPS 204 approves ML-DSA-44 (level 2), ML-DSA-65 (level 3), ML-DSA-87 (level 5)",
		}
	} else {
		result.Pass = false
		result.Score = max(0, 100-len(violations)*20)
		result.Violations = violations
	}
	return result
}

// ─── FIPS 205 (SLH-DSA) ──────────────────────────────────────────────────────

// FIPS205Rule evaluates compliance with NIST FIPS 205 (SLH-DSA / SPHINCS+).
type FIPS205Rule struct{}

func (r *FIPS205Rule) ID() string   { return "FIPS-205" }
func (r *FIPS205Rule) Name() string { return "NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard" }

func (r *FIPS205Rule) Evaluate(inventory []policy.CipherEntry) *policy.PolicyResult {
	result := &policy.PolicyResult{
		FrameworkID:   r.ID(),
		FrameworkName: r.Name(),
		EvaluatedAt:   time.Now(),
		Evidence:      policy.Evidence(inventory),
	}

	// FIPS 205 covers stateless hash-based signatures (SPHINCS+/SLH-DSA).
	// For API gateway use cases, this is typically not the primary signature algorithm.
	// We verify that if SLH-DSA is used, it's an approved parameter set.
	approvedSlhDsa := []string{
		"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
		"SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
		"SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
		"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
		"SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
		"SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
		"sphincsplus", "sphincs+",
	}

	slhDsaUsed := false
	var violations []string
	for _, c := range inventory {
		sig := strings.ToLower(c.Signature)
		if strings.Contains(sig, "slh") || strings.Contains(sig, "sphincs") {
			slhDsaUsed = true
			isApproved := false
			for _, approved := range approvedSlhDsa {
				if strings.Contains(sig, strings.ToLower(approved)) {
					isApproved = true
					break
				}
			}
			if !isApproved {
				violations = append(violations,
					fmt.Sprintf("Unapproved SLH-DSA variant %q in %q", c.Signature, c.Name))
			}
		}
	}

	if !slhDsaUsed {
		result.Pass = true
		result.Score = 100
		result.Notes = []string{"FIPS 205 (SLH-DSA) not in use — no violations"}
		return result
	}

	result.Pass = len(violations) == 0
	result.Violations = violations
	if result.Pass {
		result.Score = 100
	} else {
		result.Score = 0
	}
	return result
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func isPqcSigCipher(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "dilithium") ||
		strings.Contains(lower, "falcon") ||
		strings.Contains(lower, "sphincs")
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
