package cmd

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/qveil/qveil/cli/internal/pqc"
	"github.com/spf13/cobra"
)

var verifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify a detached ML-DSA-65 signature",
	Long: `Verify a detached ML-DSA-65 signature against a public key.

Input modes mirror "qveil sign":

  --in <file>     verify the signature against this file (or '-' for stdin)
  --hash-hex <hex> verify the signature against this pre-computed digest

The signature can be supplied as a binary file (--sig) or as a hex
string (--sig-hex). Exits 0 on valid, 1 on invalid.`,
	Example: `  # Verify a file signature
  qveil verify --pubkey signing.pem.pub --in report.json --sig report.sig

  # Verify a hex digest + hex signature (pqc-sign style)
  qveil verify --pubkey signing.pem.pub --hash-hex 9f86d0... --sig-hex 1a2b3c...`,
	RunE: runVerify,
}

func init() {
	verifyCmd.Flags().String("pubkey", "", "ML-DSA public-key PEM path (required)")
	verifyCmd.Flags().String("in", "", "input file path (or '-' for stdin)")
	verifyCmd.Flags().String("hash-hex", "", "pre-computed hex-encoded digest")
	verifyCmd.Flags().String("sig", "", "signature file path (binary)")
	verifyCmd.Flags().String("sig-hex", "", "signature as hex string")

	_ = verifyCmd.MarkFlagRequired("pubkey")
}

func runVerify(cmd *cobra.Command, args []string) error {
	pubPath, _ := cmd.Flags().GetString("pubkey")
	inPath, _ := cmd.Flags().GetString("in")
	hashHex, _ := cmd.Flags().GetString("hash-hex")
	sigPath, _ := cmd.Flags().GetString("sig")
	sigHex, _ := cmd.Flags().GetString("sig-hex")

	if inPath == "" && hashHex == "" {
		return fmt.Errorf("must specify --in <file> or --hash-hex <hex>")
	}
	if sigPath == "" && sigHex == "" {
		return fmt.Errorf("must specify --sig <file> or --sig-hex <hex>")
	}

	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return fmt.Errorf("read pubkey %s: %w", pubPath, err)
	}
	kp, err := pqc.DecodePublicPEM(pubBytes)
	if err != nil {
		// Tolerate PEMs that contain a private key — we'll derive the
		// public half. Useful when operators only have the priv file.
		kp2, err2 := pqc.DecodePrivatePEM(pubBytes)
		if err2 != nil {
			return fmt.Errorf("parse pubkey %s: %w", pubPath, err)
		}
		kp = kp2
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

	var sig []byte
	if sigHex != "" {
		sig, err = hex.DecodeString(strings.TrimSpace(sigHex))
		if err != nil {
			return fmt.Errorf("invalid --sig-hex: %w", err)
		}
	} else {
		sig, err = os.ReadFile(sigPath)
		if err != nil {
			return fmt.Errorf("read signature %s: %w", sigPath, err)
		}
	}

	if err := pqc.Verify(kp.PublicKey, msg, sig); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "qveil verify: INVALID — %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "qveil verify: OK (algo=%s, sig=%d bytes)\n", kp.Algo, len(sig))
	return nil
}
