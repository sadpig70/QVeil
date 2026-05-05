// Package cmd contains the cobra command tree for the qveil CLI.
package cmd

import (
	"github.com/spf13/cobra"
)

// Build-time injected via -ldflags.
var (
	buildVersion = "0.2.0"
	buildCommit  = "dev"
	buildDate    = "unknown"
)

var rootCmd = &cobra.Command{
	Use:   "qveil",
	Short: "PQC-aware TLS operator toolkit",
	Long: `qveil is the operator-facing CLI for the QVeil PQC-first API gateway.

It wraps liboqs (ML-KEM-768, ML-DSA-65) and provides commands that
` + "`openssl s_client`" + ` cannot:

  - PQC-aware TLS handshake inspection (qveil connect)
  - ML-DSA certificate parsing             (qveil inspect)
  - ML-DSA key generation                  (qveil keygen)
  - ML-DSA detached signing / verification (qveil sign / verify)
  - Cluster crypto-asset scanner           (qveil scan)

This is also the binary the QVeil control plane invokes as
"pqc-sign" when signing compliance reports.`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.AddCommand(connectCmd)
	rootCmd.AddCommand(inspectCmd)
	rootCmd.AddCommand(keygenCmd)
	rootCmd.AddCommand(signCmd)
	rootCmd.AddCommand(verifyCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(versionCmd)
}
