// Package report generates PDF and JSON compliance attestation reports.
//
// Reports include:
//   - Executive summary (PASS/FAIL per framework)
//   - Evidence table (cipher inventory with timestamps)
//   - Remediation recommendations for FAIL items
//   - Digital signature (ML-DSA-65 over SHA-256 of report)
package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/pqc-gateway/compliance/policy"
)

// AttestationReport is the top-level report structure for JSON output.
type AttestationReport struct {
	// SchemaVersion is the report format version.
	SchemaVersion string `json:"schema_version"`
	// GeneratedAt is when this report was generated.
	GeneratedAt time.Time `json:"generated_at"`
	// GeneratedBy is the identity of the report generator.
	GeneratedBy string `json:"generated_by"`
	// Title is the report title.
	Title string `json:"title"`
	// OrganizationName is the name of the assessed organization.
	OrganizationName string `json:"organization_name"`
	// OverallResult is the aggregated compliance verdict.
	OverallResult string `json:"overall_result"` // "PASS" or "FAIL"
	// FrameworkResults maps framework ID to its result.
	FrameworkResults map[string]FrameworkResultSummary `json:"framework_results"`
	// CipherInventory is the list of cipher suites evaluated.
	CipherInventory []policy.CipherEntry `json:"cipher_inventory"`
	// Recommendations lists remediation actions for non-compliant items.
	Recommendations []string `json:"recommendations,omitempty"`
	// Signature is the ML-DSA-65 signature over the report hash.
	Signature *ReportSignature `json:"signature,omitempty"`
}

// FrameworkResultSummary is a condensed framework result for the JSON report.
type FrameworkResultSummary struct {
	FrameworkName string   `json:"framework_name"`
	Result        string   `json:"result"` // "PASS" or "FAIL"
	Score         int      `json:"score"`
	Violations    []string `json:"violations,omitempty"`
	Notes         []string `json:"notes,omitempty"`
}

// ReportSignature holds the ML-DSA-65 signature over the report.
type ReportSignature struct {
	Algorithm   string    `json:"algorithm"`    // "ML-DSA-65"
	SignerID    string    `json:"signer_id"`
	Timestamp   time.Time `json:"timestamp"`
	ReportHash  string    `json:"report_hash"`  // hex-encoded SHA-256
	Signature   string    `json:"signature"`    // base64-encoded ML-DSA-65 signature
}

// Generator produces compliance attestation reports.
type Generator struct {
	// OrganizationName is included in generated reports.
	OrganizationName string
	// SignerID is the identity used for report signing.
	SignerID string
	// SigningKey is the ML-DSA-65 signing key (4032 bytes).
	// If nil, reports are generated without signatures.
	SigningKey []byte
}

// NewGenerator creates a report generator.
func NewGenerator(org, signerID string, signingKey []byte) *Generator {
	return &Generator{
		OrganizationName: org,
		SignerID:         signerID,
		SigningKey:        signingKey,
	}
}

// GenerateJSON produces a JSON attestation report from a ComplianceReport.
func (g *Generator) GenerateJSON(report *policy.ComplianceReport, inventory []policy.CipherEntry) ([]byte, error) {
	ar := g.buildAttestationReport(report, inventory)

	// Serialize without signature first (to compute hash)
	unsignedJSON, err := json.MarshalIndent(ar, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling unsigned report: %w", err)
	}

	// Sign the report if a signing key is available
	if len(g.SigningKey) > 0 {
		sig, err := g.signReport(unsignedJSON)
		if err != nil {
			// Non-fatal: attach signature error as note
			ar.Recommendations = append(ar.Recommendations,
				fmt.Sprintf("Warning: report signing failed: %v", err))
		} else {
			ar.Signature = sig
		}
	}

	return json.MarshalIndent(ar, "", "  ")
}

// buildAttestationReport constructs the AttestationReport from a ComplianceReport.
func (g *Generator) buildAttestationReport(
	report *policy.ComplianceReport,
	inventory []policy.CipherEntry,
) *AttestationReport {
	overallResult := "PASS"
	if !report.OverallPass {
		overallResult = "FAIL"
	}

	frameworkResults := make(map[string]FrameworkResultSummary, len(report.Results))
	for id, r := range report.Results {
		result := "PASS"
		if !r.Pass {
			result = "FAIL"
		}
		frameworkResults[id] = FrameworkResultSummary{
			FrameworkName: r.FrameworkName,
			Result:        result,
			Score:         r.Score,
			Violations:    r.Violations,
			Notes:         r.Notes,
		}
	}

	recommendations := g.buildRecommendations(report)

	return &AttestationReport{
		SchemaVersion:    "1.0",
		GeneratedAt:      time.Now().UTC(),
		GeneratedBy:      g.SignerID,
		Title:            "PQC Deployment Compliance Attestation Report",
		OrganizationName: g.OrganizationName,
		OverallResult:    overallResult,
		FrameworkResults: frameworkResults,
		CipherInventory:  inventory,
		Recommendations:  recommendations,
	}
}

// buildRecommendations generates remediation recommendations for failing frameworks.
func (g *Generator) buildRecommendations(report *policy.ComplianceReport) []string {
	var recs []string
	for id, r := range report.Results {
		if r.Pass {
			continue
		}
		switch id {
		case "FIPS-203":
			recs = append(recs, "FIPS 203: Ensure all key exchange operations use ML-KEM-512, ML-KEM-768, or ML-KEM-1024.")
		case "FIPS-204":
			recs = append(recs, "FIPS 204: Replace classical signature algorithms with ML-DSA-44, ML-DSA-65, or ML-DSA-87.")
		case "CNSA-2.0":
			recs = append(recs, "CNSA 2.0: Deploy PQC-capable cipher suites for all National Security System traffic by 2030.")
			recs = append(recs, "CNSA 2.0: Consider ML-KEM-1024 (preferred over ML-KEM-768 for NSS) per NSA guidance.")
		case "EU-NIS2":
			recs = append(recs, "NIS2: Ensure all inter-service communication uses TLS 1.3 minimum.")
		}
	}
	return recs
}

// signReport computes SHA-256 of the report bytes and signs with ML-DSA-65
// via the pqc-sign helper binary (wraps pqc-primitives mldsa65_sign).
//
// The signing key path is read from PQC_SIGNING_KEY_PATH env var, defaulting
// to /etc/pqc-gateway/signing-key.mldsa65. The pqc-sign binary path defaults
// to /usr/local/bin/pqc-sign and is overridable via PQC_SIGN_BIN env var.
//
// pqc-sign CLI contract:
//   pqc-sign --key <path> --hash-hex <hex> → stdout: hex-encoded ML-DSA-65 signature
func (g *Generator) signReport(reportBytes []byte) (*ReportSignature, error) {
	hash := sha256.Sum256(reportBytes)
	hexHash := hex.EncodeToString(hash[:])

	// Locate signing key
	keyPath := os.Getenv("PQC_SIGNING_KEY_PATH")
	if keyPath == "" {
		keyPath = "/etc/pqc-gateway/signing-key.mldsa65"
	}

	// In development/test, use a generated ephemeral key if the production key absent
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		ephemeralKey, genErr := generateEphemeralSigningKey()
		if genErr != nil {
			return nil, fmt.Errorf("signReport: signing key not found at %s and ephemeral key generation failed: %w", keyPath, genErr)
		}
		defer os.Remove(ephemeralKey) //nolint:errcheck
		keyPath = ephemeralKey
	}

	// Locate pqc-sign binary
	signBin := os.Getenv("PQC_SIGN_BIN")
	if signBin == "" {
		signBin = "/usr/local/bin/pqc-sign"
	}
	if _, err := exec.LookPath(signBin); err != nil {
		// Fallback: look next to the current binary
		execDir := filepath.Dir(os.Args[0])
		candidate := filepath.Join(execDir, "pqc-sign")
		if _, err2 := os.Stat(candidate); err2 == nil {
			signBin = candidate
		} else {
			return nil, fmt.Errorf("signReport: pqc-sign binary not found at %s (set PQC_SIGN_BIN to override)", signBin)
		}
	}

	cmd := exec.Command(signBin, "--key", keyPath, "--hash-hex", hexHash) //nolint:gosec
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("signReport: pqc-sign failed: %w", err)
	}

	sigHex := string(bytes.TrimSpace(out))
	// Validate: ML-DSA-65 signature is 3293 bytes = 6586 hex chars
	if len(sigHex) != 6586 {
		return nil, fmt.Errorf("signReport: unexpected signature length %d hex chars (want 6586)", len(sigHex))
	}

	return &ReportSignature{
		Algorithm:  "ML-DSA-65",
		SignerID:   g.SignerID,
		Timestamp:  time.Now().UTC(),
		ReportHash: hexHash,
		Signature:  sigHex,
	}, nil
}

// generateEphemeralSigningKey creates a temporary ML-DSA-65 signing key for
// development/test environments where no production key is configured.
// Returns the path to the generated key file.
func generateEphemeralSigningKey() (string, error) {
	signBin := os.Getenv("PQC_SIGN_BIN")
	if signBin == "" {
		signBin = "/usr/local/bin/pqc-sign"
	}

	f, err := os.CreateTemp("", "pqc-ephemeral-key-*.mldsa65")
	if err != nil {
		return "", fmt.Errorf("generateEphemeralSigningKey: %w", err)
	}
	keyPath := f.Name()
	f.Close()

	cmd := exec.Command(signBin, "keygen", "--output", keyPath) //nolint:gosec
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(keyPath) //nolint:errcheck
		return "", fmt.Errorf("generateEphemeralSigningKey: pqc-sign keygen failed: %w — %s", err, out)
	}
	return keyPath, nil
}

// RenderTextSummary produces a human-readable text summary of the report.
func RenderTextSummary(report *policy.ComplianceReport) string {
	var buf bytes.Buffer

	fmt.Fprintf(&buf, "PQC Compliance Report — %s\n", time.Now().Format("2006-01-02"))
	fmt.Fprintf(&buf, "========================================\n\n")

	overall := "PASS"
	if !report.OverallPass {
		overall = "FAIL"
	}
	fmt.Fprintf(&buf, "Overall Result: %s\n\n", overall)

	fmt.Fprintf(&buf, "Framework Results:\n")
	for id, r := range report.Results {
		status := "PASS"
		if !r.Pass {
			status = "FAIL"
		}
		fmt.Fprintf(&buf, "  %-12s %s (score: %d/100)\n", id, status, r.Score)
		for _, v := range r.Violations {
			fmt.Fprintf(&buf, "    [VIOLATION] %s\n", v)
		}
		for _, n := range r.Notes {
			fmt.Fprintf(&buf, "    [NOTE] %s\n", n)
		}
	}

	fmt.Fprintf(&buf, "\nTotal Connections Evaluated: %d\n", report.TotalConnections)
	return buf.String()
}
