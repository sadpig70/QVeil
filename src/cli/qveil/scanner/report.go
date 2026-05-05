package scanner

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"sort"
	"strings"
	"time"
)

// Report is the structured form of a scan run. It is the canonical
// JSON shape the QVeil control plane consumes.
type Report struct {
	Cluster     string         `json:"cluster"`
	GeneratedAt string         `json:"generated_at"`
	Total       int            `json:"total"`
	ByClass     map[string]int `json:"by_class"`
	Results     []*ProbeResult `json:"results"`
}

// BuildReport summarises a slice of probe results.
func BuildReport(cluster string, results []*ProbeResult) *Report {
	r := &Report{
		Cluster:     cluster,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Total:       len(results),
		ByClass:     map[string]int{},
		Results:     results,
	}
	for _, p := range results {
		if p == nil {
			continue
		}
		r.ByClass[string(p.Classification)]++
	}
	return r
}

// WriteJSON emits the canonical JSON form.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteTable emits the human-readable text format documented in the
// scanner README. This is the default output of `qveil scan`.
func (r *Report) WriteTable(w io.Writer) error {
	fmt.Fprintln(w, "QVeil Migration Scan Report")
	fmt.Fprintf(w, "Cluster: %s\n", strOrDash(r.Cluster))
	fmt.Fprintf(w, "Scanned: %d endpoints\n\n", r.Total)

	classes := []Classification{ClassClassicalOnly, ClassHybrid, ClassPQCReady, ClassError}
	for _, c := range classes {
		n := r.ByClass[string(c)]
		pct := 0
		if r.Total > 0 {
			pct = (n * 100) / r.Total
		}
		label := strings.ToUpper(string(c)) + ":"
		hint := ""
		if c == ClassClassicalOnly && n > 0 {
			hint = "  ← migration targets"
		}
		fmt.Fprintf(w, "%-15s %3d  (%2d%%)%s\n", label, n, pct, hint)
	}

	classical := filterByClass(r.Results, ClassClassicalOnly)
	if len(classical) > 0 {
		sort.SliceStable(classical, func(i, j int) bool {
			return classical[i].Endpoint.ConnPerMin > classical[j].Endpoint.ConnPerMin
		})
		top := 10
		if len(classical) < top {
			top = len(classical)
		}
		fmt.Fprintf(w, "\nTop %d classical-only endpoints by traffic:\n", top)
		for i := 0; i < top; i++ {
			p := classical[i]
			fmt.Fprintf(w, "  %2d. %-22s cipher=%-32s conn/min=%d\n",
				i+1, p.Endpoint.Name, strOrDash(p.CipherSuite), p.Endpoint.ConnPerMin)
		}
	}
	return nil
}

// WriteHTML emits a self-contained HTML report (no external CSS/JS).
func (r *Report) WriteHTML(w io.Writer) error {
	fmt.Fprintf(w, "<!doctype html><html><head><meta charset=\"utf-8\">")
	fmt.Fprintf(w, "<title>QVeil Migration Scan — %s</title>", html.EscapeString(r.Cluster))
	fmt.Fprintf(w, "<style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em}")
	fmt.Fprintf(w, "table{border-collapse:collapse;width:100%%}td,th{border:1px solid #ccc;padding:.4em .6em;text-align:left}")
	fmt.Fprintf(w, ".classical_only{background:#fee}.hybrid{background:#ffd}.pqc_ready{background:#dfd}.error{background:#eee;color:#666}")
	fmt.Fprintf(w, "</style></head><body>")
	fmt.Fprintf(w, "<h1>QVeil Migration Scan</h1>")
	fmt.Fprintf(w, "<p>Cluster: <b>%s</b><br>Generated: %s<br>Total endpoints: %d</p>",
		html.EscapeString(r.Cluster), html.EscapeString(r.GeneratedAt), r.Total)

	fmt.Fprintf(w, "<h2>Summary</h2><ul>")
	for _, c := range []Classification{ClassClassicalOnly, ClassHybrid, ClassPQCReady, ClassError} {
		fmt.Fprintf(w, "<li><b>%s:</b> %d</li>", html.EscapeString(string(c)), r.ByClass[string(c)])
	}
	fmt.Fprintf(w, "</ul>")

	fmt.Fprintf(w, "<h2>Endpoints</h2><table><thead><tr>")
	for _, h := range []string{"Endpoint", "Class", "TLS", "Cipher", "Sig Algorithm", "Conn/min", "Error"} {
		fmt.Fprintf(w, "<th>%s</th>", h)
	}
	fmt.Fprintf(w, "</tr></thead><tbody>")
	for _, p := range r.Results {
		fmt.Fprintf(w, "<tr class=\"%s\">", html.EscapeString(string(p.Classification)))
		for _, cell := range []string{
			p.Endpoint.Name,
			string(p.Classification),
			p.TLSVersion,
			p.CipherSuite,
			p.LeafSigAlgorithm,
			fmt.Sprintf("%d", p.Endpoint.ConnPerMin),
			p.Error,
		} {
			fmt.Fprintf(w, "<td>%s</td>", html.EscapeString(cell))
		}
		fmt.Fprintf(w, "</tr>")
	}
	fmt.Fprintf(w, "</tbody></table></body></html>")
	return nil
}

func filterByClass(rs []*ProbeResult, c Classification) []*ProbeResult {
	out := []*ProbeResult{}
	for _, r := range rs {
		if r != nil && r.Classification == c {
			out = append(out, r)
		}
	}
	return out
}

func strOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
