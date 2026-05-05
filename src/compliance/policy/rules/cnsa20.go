// Package rules — NSA CNSA 2.0 and EU NIS2 compliance rules.
package rules

import (
	"fmt"
	"strings"
	"time"

	"github.com/pqc-gateway/compliance/policy"
)

// CNSA20Rule evaluates compliance with NSA Commercial National Security Algorithm Suite 2.0.
//
// Key requirements for 2030 deadline:
//   - Key exchange: ML-KEM-1024 (preferred) or ML-KEM-768
//   - Digital signatures: ML-DSA-87 or ML-DSA-65
//   - Hash: SHA-384 or SHA-512
//   - Symmetric: AES-256
//
// Reference: https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
type CNSA20Rule struct{}

func (r *CNSA20Rule) ID() string   { return "CNSA-2.0" }
func (r *CNSA20Rule) Name() string { return "NSA CNSA 2.0 — Commercial National Security Algorithm Suite 2.0" }

func (r *CNSA20Rule) Evaluate(inventory []policy.CipherEntry) *policy.PolicyResult {
	result := &policy.PolicyResult{
		FrameworkID:   r.ID(),
		FrameworkName: r.Name(),
		EvaluatedAt:   time.Now(),
		Evidence:      policy.Evidence(inventory),
	}

	// CNSA 2.0 approved KEMs
	approvedKEMs := []string{
		"ML-KEM-1024",
		"ML-KEM-768",         // accepted during transition
		"kyber1024",
		"kyber768",
		"x25519kyber768",     // hybrid: X25519+Kyber768
		"X25519Kyber768Draft00",
	}

	// CNSA 2.0 approved signature algorithms
	approvedSigs := []string{
		"ML-DSA-87",
		"ML-DSA-65",
		"mldsa87",
		"mldsa65",
		"dilithium5",
		"dilithium3",
	}

	var violations []string
	var notes []string
	pqcConnections := int64(0)
	totalConnections := int64(0)
	classicalOnlyCiphers := []string{}

	for _, c := range inventory {
		totalConnections += c.ConnectionCount
		kemApproved := false
		kem := c.KeyExchange
		if kem == "" {
			kem = c.Name
		}

		for _, approved := range approvedKEMs {
			if strings.EqualFold(kem, approved) ||
				strings.Contains(strings.ToLower(kem), strings.ToLower(approved)) {
				kemApproved = true
				break
			}
		}

		if kemApproved {
			pqcConnections += c.ConnectionCount

			// Check signature if specified
			if c.Signature != "" {
				sigApproved := false
				for _, approved := range approvedSigs {
					if strings.EqualFold(c.Signature, approved) ||
						strings.Contains(strings.ToLower(c.Signature), strings.ToLower(approved)) {
						sigApproved = true
						break
					}
				}
				if !sigApproved {
					violations = append(violations,
						fmt.Sprintf("Cipher %q uses unapproved signature algorithm %q (CNSA 2.0 requires ML-DSA-65 or ML-DSA-87)",
							c.Name, c.Signature))
				}
			}

			// Check TLS version (must be TLS 1.3)
			if c.TlsVersion != "" && c.TlsVersion != "TLSv1.3" && c.TlsVersion != "TLS1.3" {
				violations = append(violations,
					fmt.Sprintf("Cipher %q uses %q — CNSA 2.0 requires TLS 1.3",
						c.Name, c.TlsVersion))
			}

			// Note: ML-KEM-768 is accepted but ML-KEM-1024 is preferred for NSS
			if !isPreferredCnsa(kem) {
				notes = append(notes,
					fmt.Sprintf("Cipher %q uses ML-KEM-768 (accepted during 2024–2030 transition, ML-KEM-1024 preferred for NSS)",
						c.Name))
			}
		} else {
			classicalOnlyCiphers = append(classicalOnlyCiphers, c.Name)
		}
	}

	// If any connections use classical-only ciphers, that's a CNSA 2.0 violation
	if len(classicalOnlyCiphers) > 0 {
		violations = append(violations,
			fmt.Sprintf("Non-PQC cipher suites detected (%d ciphers) — CNSA 2.0 requires PQC for all national security systems by 2030: %s",
				len(classicalOnlyCiphers), strings.Join(classicalOnlyCiphers, ", ")))
	}

	if totalConnections == 0 {
		result.Pass = false
		result.Score = 0
		result.Violations = []string{"No cipher inventory — cannot verify CNSA 2.0 compliance"}
		return result
	}

	result.Pass = len(violations) == 0
	result.Violations = violations
	result.Notes = notes

	if result.Pass {
		result.Score = 100
	} else {
		// Score based on PQC adoption rate
		pqcRatio := float64(pqcConnections) / float64(totalConnections)
		result.Score = int(pqcRatio * 100)
	}

	result.Notes = append(result.Notes,
		"CNSA 2.0 compliance deadline: 2030 for National Security Systems",
		"Current requirement: plan and begin PQC transition",
		"2026 requirement: new systems must support PQC",
	)
	return result
}

// isPreferredCnsa returns true if the KEM is ML-KEM-1024 (preferred by NSA).
func isPreferredCnsa(kem string) bool {
	lower := strings.ToLower(kem)
	return strings.Contains(lower, "1024") || strings.Contains(lower, "kyber1024")
}

// ─── EU NIS2 ──────────────────────────────────────────────────────────────────

// NIS2Rule evaluates compliance with EU NIS2 Directive encryption requirements.
//
// Key obligation: encryption in transit for essential and important entities.
// PQC readiness is encouraged but not yet mandated by specific algorithms.
// Reference: EU Directive 2022/2555 (NIS2)
type NIS2Rule struct{}

func (r *NIS2Rule) ID() string   { return "EU-NIS2" }
func (r *NIS2Rule) Name() string { return "EU NIS2 Directive — Network and Information Security (Encryption in Transit)" }

func (r *NIS2Rule) Evaluate(inventory []policy.CipherEntry) *policy.PolicyResult {
	result := &policy.PolicyResult{
		FrameworkID:   r.ID(),
		FrameworkName: r.Name(),
		EvaluatedAt:   time.Now(),
		Evidence:      policy.Evidence(inventory),
	}

	var violations []string
	var notes []string
	allEncrypted := true
	pqcReadiness := false

	for _, c := range inventory {
		// NIS2 requires encryption in transit (TLS must be used)
		if c.TlsVersion == "" || strings.ToLower(c.TlsVersion) == "none" || strings.ToLower(c.TlsVersion) == "plaintext" {
			violations = append(violations,
				fmt.Sprintf("Unencrypted traffic detected in cipher entry %q — NIS2 requires encryption in transit",
					c.Name))
			allEncrypted = false
			continue
		}

		// Warn about TLS 1.2 (1.3 strongly recommended)
		if c.TlsVersion == "TLSv1.2" || c.TlsVersion == "TLS1.2" {
			notes = append(notes,
				fmt.Sprintf("Cipher %q uses TLS 1.2 — TLS 1.3 is strongly recommended under NIS2 for new systems",
					c.Name))
		}

		// PQC readiness check
		if isNis2PqcReady(c) {
			pqcReadiness = true
		}
	}

	if len(inventory) == 0 {
		result.Pass = false
		result.Score = 0
		result.Violations = []string{"No cipher inventory — cannot verify NIS2 compliance"}
		return result
	}

	if !pqcReadiness {
		notes = append(notes,
			"No PQC-capable ciphers detected — NIS2 encourages quantum-readiness planning per ENISA guidance")
	}

	result.Pass = allEncrypted && len(violations) == 0
	result.Violations = violations
	result.Notes = append(notes,
		"NIS2 Article 21(2)(h): state of the art encryption and, where appropriate, multi-factor authentication",
		"ENISA recommends PQC migration planning by 2025",
		"NIS2 compliance requires encryption in transit — classical TLS currently satisfies this obligation",
	)

	if result.Pass {
		result.Score = 100
		if pqcReadiness {
			result.Notes = append(result.Notes, "PQC-ready cipher suites detected — exceeds minimum NIS2 requirements")
		}
	} else {
		result.Score = 0
	}
	return result
}

// isNis2PqcReady returns true if the cipher entry demonstrates PQC readiness.
func isNis2PqcReady(c policy.CipherEntry) bool {
	lower := strings.ToLower(c.Name + " " + c.KeyExchange + " " + c.Signature)
	return strings.Contains(lower, "kyber") ||
		strings.Contains(lower, "mlkem") ||
		strings.Contains(lower, "ml-kem") ||
		strings.Contains(lower, "dilithium") ||
		strings.Contains(lower, "mldsa") ||
		strings.Contains(lower, "pqc")
}
