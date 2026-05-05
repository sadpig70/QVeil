// Package main is the entry point for the qveil operator CLI.
//
// qveil is a PQC-aware replacement for the bits of `openssl s_client`
// that PQC operators reach for daily: handshake inspection, ML-DSA
// certificate parsing, ML-DSA key generation, and detached signing.
//
// It is also the same binary the QVeil control plane invokes as
// `pqc-sign` (see src/compliance/report/generator.go) and as the
// migration scanner (`qveil scan`).
package main

import (
	"fmt"
	"os"

	"github.com/qveil/qveil/cli/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "qveil:", err)
		os.Exit(1)
	}
}
