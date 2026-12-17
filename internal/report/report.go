// Package report renders audit results.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/amitm0/ai-gateway-auditor/internal/audit"
)

func JSON(w io.Writer, r *audit.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

var icon = map[audit.Status]string{audit.Pass: "PASS", audit.Fail: "FAIL", audit.Warn: "WARN", audit.Skip: "SKIP"}

func Text(w io.Writer, r *audit.Result) {
	fmt.Fprintf(w, "AI Gateway Governance Audit\n  target: %s\n  policy: %s\n  took:   %dms\n\n", r.Target, r.Policy, r.DurationMs)
	fs := append([]audit.Finding(nil), r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Category < fs[j].Category })
	for _, f := range fs {
		fmt.Fprintf(w, "[%s] %-9s %-12s %s\n         %s\n", icon[f.Status], f.Severity, f.ID, f.Title, f.Detail)
		if f.Status == audit.Fail || f.Status == audit.Warn {
			fmt.Fprintf(w, "         fix: %s\n", f.Remediation)
		}
	}
	verdict := "COMPLIANT"
	if !r.Compliant {
		verdict = "NON-COMPLIANT"
	}
	fmt.Fprintf(w, "\nScore: %d/100  pass=%d fail=%d warn=%d skip=%d  => %s\n",
		r.Score, r.Summary.Pass, r.Summary.Fail, r.Summary.Warn, r.Summary.Skip, verdict)
}
