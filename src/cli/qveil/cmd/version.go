package cmd

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print qveil version, build commit, and runtime info",
	Example: `  qveil version
  qveil version --short`,
	RunE: func(cmd *cobra.Command, args []string) error {
		short, _ := cmd.Flags().GetBool("short")
		if short {
			fmt.Println(buildVersion)
			return nil
		}
		fmt.Printf("qveil %s\n", buildVersion)
		fmt.Printf("  commit: %s\n", buildCommit)
		fmt.Printf("  built : %s\n", buildDate)
		fmt.Printf("  go    : %s\n", runtime.Version())
		fmt.Printf("  os/arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
		fmt.Printf("  pqc   : ML-KEM-768, ML-DSA-65 (liboqs)\n")
		return nil
	},
}

func init() {
	versionCmd.Flags().Bool("short", false, "print only the semantic version")
}
