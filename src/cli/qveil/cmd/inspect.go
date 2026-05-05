package cmd

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var inspectCmd = &cobra.Command{
	Use:   "inspect <cert.pem>",
	Short: "Parse and decode an X.509 certificate, including ML-DSA",
	Long: `Parse a PEM-encoded X.509 certificate and print its fields in a
PQC-aware format. Unlike "openssl x509 -text" this command:

  - Recognises ML-DSA-44/65/87 signature algorithms by OID
  - Reports approximate public-key size in bytes
  - Highlights expired / not-yet-valid certificates
  - Prints SAN list, key usage, and basic constraints concisely

Pass '-' as the path to read PEM from stdin.`,
	Example: `  qveil inspect server.pem
  qveil inspect /etc/qveil/leaf.pem --chain
  cat cert.pem | qveil inspect -`,
	Args: cobra.ExactArgs(1),
	RunE: runInspect,
}

func init() {
	inspectCmd.Flags().Bool("chain", false, "process every CERTIFICATE block in the file (chain inspection)")
}

func runInspect(cmd *cobra.Command, args []string) error {
	path := args[0]
	var raw []byte
	var err error
	if path == "-" {
		raw, err = readInput("-")
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}

	chain, _ := cmd.Flags().GetBool("chain")
	out := cmd.OutOrStdout()

	rest := raw
	idx := 0
	found := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			fmt.Fprintf(out, "cert[%d]: parse error: %v\n", idx, err)
			idx++
			continue
		}
		if found > 0 {
			fmt.Fprintln(out, strings.Repeat("─", 64))
		}
		printInspectCert(out, idx, c)
		idx++
		found++
		if !chain {
			break
		}
	}
	if found == 0 {
		return fmt.Errorf("no CERTIFICATE PEM blocks found in %s", path)
	}
	return nil
}

func printInspectCert(out interface {
	Write([]byte) (int, error)
}, idx int, c *x509.Certificate) {
	fmt.Fprintf(out, "qveil inspect: certificate #%d\n", idx)
	fmt.Fprintf(out, "  subject         : %s\n", c.Subject.String())
	fmt.Fprintf(out, "  issuer          : %s\n", c.Issuer.String())
	fmt.Fprintf(out, "  serial          : %s\n", c.SerialNumber.String())
	fmt.Fprintf(out, "  signature algo  : %s\n", classifySigAlg(c))
	fmt.Fprintf(out, "  public key algo : %s\n", c.PublicKeyAlgorithm.String())
	fmt.Fprintf(out, "  pubkey bytes    : %d (raw SPKI)\n", len(c.RawSubjectPublicKeyInfo))

	now := time.Now()
	state := "valid"
	if now.Before(c.NotBefore) {
		state = "NOT-YET-VALID"
	} else if now.After(c.NotAfter) {
		state = "EXPIRED"
	}
	fmt.Fprintf(out, "  validity        : %s → %s [%s]\n",
		c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339), state)

	if len(c.DNSNames) > 0 {
		fmt.Fprintf(out, "  DNS SANs        : %s\n", strings.Join(c.DNSNames, ", "))
	}
	if len(c.IPAddresses) > 0 {
		ips := make([]string, len(c.IPAddresses))
		for i, ip := range c.IPAddresses {
			ips[i] = ip.String()
		}
		fmt.Fprintf(out, "  IP SANs         : %s\n", strings.Join(ips, ", "))
	}
	fmt.Fprintf(out, "  key usage       : %s\n", keyUsageString(c.KeyUsage))
	if len(c.ExtKeyUsage) > 0 {
		fmt.Fprintf(out, "  ext key usage   : %s\n", extKeyUsageString(c.ExtKeyUsage))
	}
	if c.IsCA {
		path := "unlimited"
		if c.MaxPathLenZero {
			path = "0"
		} else if c.MaxPathLen > 0 {
			path = fmt.Sprintf("%d", c.MaxPathLen)
		}
		fmt.Fprintf(out, "  basic constraints: CA=true, pathLen=%s\n", path)
	}
	if len(c.Extensions) > 0 {
		fmt.Fprintf(out, "  extensions      : %d total\n", len(c.Extensions))
	}
}

func keyUsageString(u x509.KeyUsage) string {
	parts := []string{}
	cases := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
	}
	for _, c := range cases {
		if u&c.bit != 0 {
			parts = append(parts, c.name)
		}
	}
	if len(parts) == 0 {
		return "(none)"
	}
	return strings.Join(parts, ", ")
}

func extKeyUsageString(us []x509.ExtKeyUsage) string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageServerAuth:      "ServerAuth",
		x509.ExtKeyUsageClientAuth:      "ClientAuth",
		x509.ExtKeyUsageCodeSigning:     "CodeSigning",
		x509.ExtKeyUsageEmailProtection: "EmailProtection",
		x509.ExtKeyUsageOCSPSigning:     "OCSPSigning",
		x509.ExtKeyUsageTimeStamping:    "TimeStamping",
	}
	parts := []string{}
	for _, u := range us {
		if n, ok := names[u]; ok {
			parts = append(parts, n)
		} else {
			parts = append(parts, fmt.Sprintf("ExtKeyUsage(%d)", u))
		}
	}
	return strings.Join(parts, ", ")
}
