package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/qveil/qveil/cli/internal/pqc"
	"github.com/spf13/cobra"
)

var keygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "Generate a fresh ML-DSA keypair",
	Long: `Generate an ML-DSA keypair (default ML-DSA-65) and write the
private key in QVeil PEM format. The matching public key is written
to <out>.pub by default.

This subcommand is also reachable as ` + "`qveil sign keygen`" + ` for
backward compatibility with the legacy pqc-sign CLI contract used
by src/compliance/report/generator.go.`,
	Example: `  # Generate ML-DSA-65 (FIPS 204 default)
  qveil keygen --algo ml-dsa-65 --out signing-key.pem

  # Match the pqc-sign contract used by the report generator
  qveil keygen --output /tmp/ephemeral.mldsa65

  # Backward-compat alias
  qveil sign keygen --output /tmp/key.pem`,
	RunE: runKeygen,
}

// keygenAlias is what `qveil sign keygen` resolves to. Cobra can't
// alias subcommands, so we register a parallel command under signCmd.
var keygenAlias = &cobra.Command{
	Use:    "keygen",
	Short:  "Alias for `qveil keygen` (legacy pqc-sign contract)",
	Hidden: true,
	RunE:   runKeygen,
}

func init() {
	for _, c := range []*cobra.Command{keygenCmd, keygenAlias} {
		c.Flags().String("algo", pqc.AlgoMLDSA65, "PQC algorithm (ml-dsa-44, ml-dsa-65, ml-dsa-87)")
		// Both --out and --output are accepted; --output is the legacy form.
		c.Flags().String("out", "", "private-key output path")
		c.Flags().String("output", "", "private-key output path (alias of --out)")
		c.Flags().String("pub-out", "", "public-key output path (default: <out>.pub)")
		c.Flags().Bool("force", false, "overwrite existing output files")
	}
}

func runKeygen(cmd *cobra.Command, args []string) error {
	algo, _ := cmd.Flags().GetString("algo")
	outPath, _ := cmd.Flags().GetString("out")
	if outPath == "" {
		outPath, _ = cmd.Flags().GetString("output")
	}
	if outPath == "" {
		return fmt.Errorf("--out (or --output) is required")
	}
	pubPath, _ := cmd.Flags().GetString("pub-out")
	force, _ := cmd.Flags().GetBool("force")

	algo = strings.ToLower(strings.TrimSpace(algo))
	kp, err := pqc.Keygen(algo)
	if err != nil {
		return err
	}

	if pubPath == "" {
		pubPath = outPath + ".pub"
	}

	if err := writeFile(outPath, pqc.EncodePrivatePEM(kp), 0o600, force); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := writeFile(pubPath, pqc.EncodePublicPEM(kp), 0o644, force); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}

	abs, _ := filepath.Abs(outPath)
	fmt.Fprintf(cmd.OutOrStdout(), "qveil keygen: wrote %s key\n", kp.Algo)
	fmt.Fprintf(cmd.OutOrStdout(), "  private: %s (mode 0600)\n", abs)
	pubAbs, _ := filepath.Abs(pubPath)
	fmt.Fprintf(cmd.OutOrStdout(), "  public : %s\n", pubAbs)
	return nil
}

func writeFile(path string, data []byte, mode os.FileMode, force bool) error {
	flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !force {
		flag |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flag, mode)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
