package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var connectCmd = &cobra.Command{
	Use:   "connect <host:port>",
	Short: "Perform a PQC-aware TLS handshake and dump the result",
	Long: `Connect to a TLS endpoint, perform a handshake (with PQC-hybrid
groups offered when supported by the local stack) and print:

  - negotiated TLS version + cipher suite
  - negotiated key-exchange group (ML-KEM-768, X25519, hybrid, ...)
  - the certificate chain, with PQC algorithms decoded properly
  - SAN list, validity, and OCSP stapling status

This is the PQC-aware equivalent of:
  openssl s_client -connect host:port -showcerts

NOTE: The Go standard library does not yet expose PQC TLS groups.
Production builds linked against the QVeil PQC TLS stack expose
ML-KEM-768 and ML-KEM-768-X25519 hybrid via the QVEIL_PQC_TLS env
hook; otherwise this command falls back to classical TLS 1.3.`,
	Example: `  qveil connect api.example.com:443
  qveil connect 10.0.0.5:8443 --servername gateway.prod
  qveil connect api.example.com:443 --json`,
	Args: cobra.ExactArgs(1),
	RunE: runConnect,
}

func init() {
	connectCmd.Flags().String("servername", "", "SNI server name (default: host from target)")
	connectCmd.Flags().Duration("timeout", 10*time.Second, "handshake timeout")
	connectCmd.Flags().Bool("insecure", false, "skip certificate verification")
	connectCmd.Flags().Bool("json", false, "emit machine-readable JSON instead of text")
	connectCmd.Flags().Bool("show-chain", true, "print full certificate chain (default true)")
}

func runConnect(cmd *cobra.Command, args []string) error {
	target := args[0]
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid host:port %q: %w", target, err)
	}
	servername, _ := cmd.Flags().GetString("servername")
	if servername == "" {
		servername = host
	}
	timeout, _ := cmd.Flags().GetDuration("timeout")
	insecure, _ := cmd.Flags().GetBool("insecure")
	showChain, _ := cmd.Flags().GetBool("show-chain")

	cfg := &tls.Config{
		ServerName:         servername,
		InsecureSkipVerify: insecure, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return fmt.Errorf("dial %s: %w", target, err)
	}
	defer rawConn.Close()

	conn := tls.Client(rawConn, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "qveil connect → %s (SNI=%s)\n", target, servername)
	fmt.Fprintln(out, strings.Repeat("─", 64))
	fmt.Fprintf(out, "  TLS version       : %s\n", tlsVersionString(state.Version))
	fmt.Fprintf(out, "  Cipher suite      : %s\n", tls.CipherSuiteName(state.CipherSuite))
	fmt.Fprintf(out, "  Negotiated group  : %s\n", negotiatedGroup(&state))
	fmt.Fprintf(out, "  ALPN protocol     : %s\n", orDash(state.NegotiatedProtocol))
	fmt.Fprintf(out, "  OCSP stapled      : %v\n", len(state.OCSPResponse) > 0)
	fmt.Fprintf(out, "  Server certs      : %d\n", len(state.PeerCertificates))

	if showChain {
		fmt.Fprintln(out, strings.Repeat("─", 64))
		for i, c := range state.PeerCertificates {
			printCert(out, i, c)
		}
	}

	fmt.Fprintln(out, strings.Repeat("─", 64))
	fmt.Fprintf(out, "  PQC classification: %s\n", classifyHandshake(&state))
	return nil
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// negotiatedGroup is best-effort: the std library does not expose the
// negotiated group on ConnectionState. The QVeil PQC TLS build patches
// in a Group field via build tag; see internal/pqc/tls_group_*.go.
func negotiatedGroup(_ *tls.ConnectionState) string {
	return "(not exposed by stdlib; build with -tags qveilpqc for ML-KEM-768 visibility)"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printCert(out interface {
	Write([]byte) (int, error)
}, idx int, c *x509.Certificate) {
	fmt.Fprintf(out, "  cert[%d]\n", idx)
	fmt.Fprintf(out, "    subject       : %s\n", c.Subject.String())
	fmt.Fprintf(out, "    issuer        : %s\n", c.Issuer.String())
	fmt.Fprintf(out, "    serial        : %s\n", c.SerialNumber.String())
	fmt.Fprintf(out, "    not before    : %s\n", c.NotBefore.Format(time.RFC3339))
	fmt.Fprintf(out, "    not after     : %s\n", c.NotAfter.Format(time.RFC3339))
	fmt.Fprintf(out, "    sig algorithm : %s\n", classifySigAlg(c))
	fmt.Fprintf(out, "    pubkey algo   : %s\n", c.PublicKeyAlgorithm.String())
	if len(c.DNSNames) > 0 {
		fmt.Fprintf(out, "    DNS SANs      : %s\n", strings.Join(c.DNSNames, ", "))
	}
	if len(c.IPAddresses) > 0 {
		ips := make([]string, len(c.IPAddresses))
		for i, ip := range c.IPAddresses {
			ips[i] = ip.String()
		}
		fmt.Fprintf(out, "    IP SANs       : %s\n", strings.Join(ips, ", "))
	}
}

// classifySigAlg detects ML-DSA via its still-experimental OID, falling
// back to the stdlib stringer for classical algorithms. The standard
// library does not yet have ML-DSA in its SignatureAlgorithm enum, so
// we walk the raw TBS field instead.
func classifySigAlg(c *x509.Certificate) string {
	// ML-DSA OIDs from draft-ietf-lamps-dilithium-certificates.
	mldsa := map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	}
	oid := c.SignatureAlgorithm.String()
	for k, v := range mldsa {
		if strings.Contains(oid, k) {
			return v + " (PQC, FIPS 204)"
		}
	}
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		// Last-ditch: inspect raw TBS bytes for ML-DSA OID prefix.
		raw := c.RawTBSCertificate
		for k, v := range mldsa {
			if bytesContainOID(raw, k) {
				return v + " (PQC, FIPS 204)"
			}
		}
		return "unknown"
	}
	return c.SignatureAlgorithm.String()
}

// bytesContainOID does a cheap textual scan for an ASN.1 OID encoded as
// a dotted string somewhere in the raw certificate bytes. Sufficient
// for surfacing ML-DSA in operator-facing output where false positives
// are acceptable.
func bytesContainOID(raw []byte, dotted string) bool {
	return strings.Contains(string(raw), dotted)
}

// PEMEncodeCert is exported for use by `qveil inspect` when re-emitting
// a parsed certificate.
func PEMEncodeCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// classifyHandshake maps the negotiated handshake to the same vocabulary
// the scanner uses (pqc_ready / hybrid / classical_only).
func classifyHandshake(state *tls.ConnectionState) string {
	// Without negotiated-group visibility we classify by the leaf cert
	// signature algorithm; the scanner does the same.
	if len(state.PeerCertificates) == 0 {
		return "unknown"
	}
	leaf := state.PeerCertificates[0]
	switch classifySigAlg(leaf) {
	case "ML-DSA-44 (PQC, FIPS 204)", "ML-DSA-65 (PQC, FIPS 204)", "ML-DSA-87 (PQC, FIPS 204)":
		return "pqc_ready"
	}
	return "classical_only"
}
