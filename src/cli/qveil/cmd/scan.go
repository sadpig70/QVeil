package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/qveil/qveil/cli/scanner"
	"github.com/spf13/cobra"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Crawl a cluster (or endpoint list) and classify TLS endpoints",
	Long: `qveil scan probes every TLS endpoint reachable through a Kubernetes
cluster (Services + Ingresses) or a plain endpoints file and classifies
each one as:

  pqc_ready       — leaf cert is ML-DSA, or pure-PQC group negotiated
  hybrid          — hybrid PQC+classical group negotiated
  classical_only  — RSA/ECDSA cert and classical group only
  error           — endpoint unreachable or handshake failed

The default report is a compact text summary with a Top-10 of
classical-only endpoints ranked by traffic. Use --format=json or
--format=html for machine-readable output.`,
	Example: `  # Scan everything reachable through the default kubeconfig
  qveil scan --cluster ~/.kube/config

  # Scan a static list of endpoints
  qveil scan --endpoints prod-tls.txt

  # Emit JSON for the QVeil control plane
  qveil scan --endpoints prod-tls.txt --format json --out scan.json

  # Emit a self-contained HTML report
  qveil scan --cluster ~/.kube/config --format html --out scan.html`,
	RunE: runScan,
}

func init() {
	scanCmd.Flags().String("cluster", "", "kubeconfig path; discovers Services + Ingresses")
	scanCmd.Flags().String("endpoints", "", "endpoints file (host:port per line, '#' for comments)")
	scanCmd.Flags().String("cluster-name", "", "label written into the report (default: derived from kubeconfig context)")
	scanCmd.Flags().String("format", "table", "output format: table | json | html")
	scanCmd.Flags().String("out", "", "output path (default: stdout)")
	scanCmd.Flags().Duration("timeout", 8*time.Second, "per-probe timeout")
	scanCmd.Flags().Int("concurrency", 16, "max concurrent TLS probes")
}

func runScan(cmd *cobra.Command, args []string) error {
	cluster, _ := cmd.Flags().GetString("cluster")
	epFile, _ := cmd.Flags().GetString("endpoints")
	clusterName, _ := cmd.Flags().GetString("cluster-name")
	format, _ := cmd.Flags().GetString("format")
	outPath, _ := cmd.Flags().GetString("out")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	conc, _ := cmd.Flags().GetInt("concurrency")

	if cluster == "" && epFile == "" {
		return fmt.Errorf("must specify --cluster <kubeconfig> or --endpoints <file>")
	}
	if cluster != "" && epFile != "" {
		return fmt.Errorf("--cluster and --endpoints are mutually exclusive")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var eps []scanner.Endpoint
	var err error
	if cluster != "" {
		eps, err = scanner.DiscoverFromKubeconfig(ctx, cluster)
		if err != nil {
			return fmt.Errorf("discover cluster: %w", err)
		}
		if clusterName == "" {
			clusterName = "kube:" + cluster
		}
	} else {
		eps, err = scanner.LoadEndpointsFile(epFile)
		if err != nil {
			return fmt.Errorf("load endpoints %s: %w", epFile, err)
		}
		if clusterName == "" {
			clusterName = "file:" + epFile
		}
	}
	if len(eps) == 0 {
		return fmt.Errorf("no endpoints discovered")
	}

	fmt.Fprintf(cmd.ErrOrStderr(), "qveil scan: probing %d endpoint(s), concurrency=%d, timeout=%s\n",
		len(eps), conc, timeout)

	results := scanner.ProbeAll(ctx, eps, timeout, conc)
	report := scanner.BuildReport(clusterName, results)

	out, closeFn, err := openOut(outPath)
	if err != nil {
		return err
	}
	defer closeFn()

	switch strings.ToLower(format) {
	case "json":
		return report.WriteJSON(out)
	case "html":
		return report.WriteHTML(out)
	case "table", "":
		return report.WriteTable(out)
	default:
		return fmt.Errorf("unknown format %q (want: table | json | html)", format)
	}
}

func openOut(path string) (*os.File, func(), error) {
	if path == "" {
		return os.Stdout, func() {}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", path, err)
	}
	return f, func() { f.Close() }, nil
}
