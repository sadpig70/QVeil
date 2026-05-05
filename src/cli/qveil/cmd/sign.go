package cmd

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/qveil/qveil/cli/internal/pqc"
	"github.com/spf13/cobra"
)

var signCmd = &cobra.Command{
	Use:   "sign",
	Short: "Produce a detached ML-DSA-65 signature",
	Long: `Sign data with an ML-DSA-65 private key.

Two input modes are supported:

  --in <file>     hash the file contents (or '-' for stdin) and sign
  --hash-hex <hex> sign a pre-computed digest (hex-encoded)

The --hash-hex flag is the contract used by the QVeil control plane's
report generator (src/compliance/report/generator.go). When --hash-hex
is supplied the signature is printed to stdout as a hex string and no
--out file is required, matching pqc-sign behavior.`,
	Example: `  # Sign a file (writes detached binary signature)
  qveil sign --key signing.pem --in report.json --out report.sig

  # Sign a SHA-256 digest, hex output to stdout (pqc-sign contract)
  qveil sign --key signing.pem --hash-hex 9f86d081...

  # Pipe data through stdin
  cat report.json | qveil sign --key signing.pem --in - --out report.sig`,
	RunE: runSign,
}

func init() {
	signCmd.Flags().String("key", "", "ML-DSA private-key PEM path (required)")
	signCmd.Flags().String("in", "", "input file path (or '-' for stdin)")
	signCmd.Flags().String("hash-hex", "", "pre-computed hex-encoded digest to sign")
	signCmd.Flags().String("out", "", "signature output path (binary). Omit with --hash-hex to write hex to stdout")
	signCmd.Flags().Bool("force", false, "overwrite existing output file")

	_ = signCmd.MarkFlagRequired("key")

	// Backward-compat: `qveil sign keygen ...` resolves to keygenAlias.
	signCmd.AddCommand(keygenAlias)
}

func runSign(cmd *cobra.Command, args []string) error {
	keyPath, _ := cmd.Flags().GetString("key")
	inPath, _ := cmd.Flags().GetString("in")
	hashHex, _ := cmd.Flags().GetString("hash-hex")
	outPath, _ := cmd.Flags().GetString("out")
	force, _ := cmd.Flags().GetBool("force")

	if inPath == "" && hashHex == "" {
		return fmt.Errorf("must specify --in <file> or --hash-hex <hex>")
	}
	if inPath != "" && hashHex != "" {
		return fmt.Errorf("--in and --hash-hex are mutually exclusive")
	}

	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read key %s: %w", keyPath, err)
	}
	kp, err := pqc.DecodePrivatePEM(keyBytes)
	if err != nil {
		return fmt.Errorf("parse key %s: %w", keyPath, err)
	}

	var msg []byte
	if hashHex != "" {
		msg, err = hex.DecodeString(strings.TrimSpace(hashHex))
		if err != nil {
			return fmt.Errorf("invalid --hash-hex: %w", err)
		}
	} else {
		msg, err = readInput(inPath)
		if err != nil {
			return fmt.Errorf("read input %s: %w", inPath, err)
		}
	}

	// Use the public key the PEM decoder reconstructed so the signature
	// is bit-identical to what Verify will recompute. This is also what
	// the real liboqs Sign needs internally.
	sig, err := pqc.SignWithKeypair(kp, msg)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}

	// pqc-sign contract: --hash-hex with no --out → hex on stdout.
	if hashHex != "" && outPath == "" {
		fmt.Fprintln(cmd.OutOrStdout(), hex.EncodeToString(sig))
		return nil
	}

	if outPath == "" {
		return fmt.Errorf("--out is required (or use --hash-hex to print hex to stdout)")
	}
	if err := writeFile(outPath, sig, 0o644, force); err != nil {
		return fmt.Errorf("write signature: %w", err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "qveil sign: wrote %d-byte signature to %s (algo=%s)\n",
		len(sig), outPath, kp.Algo)
	return nil
}

func readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}
