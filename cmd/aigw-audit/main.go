// aigw-audit audits a third-party AI gateway against the organization's
// governance policy.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/amitm0/ai-gateway-auditor/internal/audit"
	"github.com/amitm0/ai-gateway-auditor/internal/policy"
	"github.com/amitm0/ai-gateway-auditor/internal/provider"
	"github.com/amitm0/ai-gateway-auditor/internal/report"
	"github.com/amitm0/ai-gateway-auditor/internal/sigv4"
)

func main() { os.Exit(run()) }

func run() int {
	var (
		url      = flag.String("url", "", "gateway base URL, e.g. https://gw.example.com (required)")
		key      = flag.String("key", os.Getenv("AIGW_API_KEY"), "API key (or env AIGW_API_KEY)")
		provName = flag.String("provider", "", "API shape: "+strings.Join(provider.Names(), "|")+" (default: from policy, else openai)")
		model    = flag.String("model", "", "approved model used for probes (default: first allowed_models entry)")
		polPath  = flag.String("policy", "policies/default.yaml", "governance policy file")
		format   = flag.String("format", "text", "output format: text | json")
		insecure = flag.Bool("insecure", false, "skip TLS verification (self-signed test gateways only)")
		timeout  = flag.Duration("timeout", 15*time.Second, "per-request timeout")
	)
	flag.Parse()
	if *url == "" {
		fmt.Fprintln(os.Stderr, "error: -url is required")
		flag.Usage()
		return 2
	}
	pol, err := policy.Load(*polPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if *provName != "" {
		pol.Gateway.Provider = *provName
	}
	prov, err := provider.New(pol.Gateway.Provider, provider.Config{
		ChatPath: pol.Gateway.ChatPath, AuthHeader: pol.Gateway.AuthHeader, AuthScheme: pol.Gateway.AuthScheme,
		Region: pol.Gateway.Region, Project: pol.Gateway.Project, Location: pol.Gateway.Location,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	creds := provider.Creds{APIKey: *key, AWS: sigv4.Credentials{
		AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
		SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
		SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
	}}
	if prov.Name() == "bedrock" && creds.AWS.AccessKeyID == "" && creds.APIKey == "" {
		fmt.Fprintln(os.Stderr, "error: bedrock needs AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (SigV4) or -key (Bedrock API key)")
		return 2
	}
	m := *model
	if m == "" && len(pol.Requirements.AllowedModels) > 0 {
		m = pol.Requirements.AllowedModels[0]
	}
	res := audit.Run(audit.Target{BaseURL: *url, Creds: creds, Model: m, Insecure: *insecure, Timeout: *timeout}, pol, prov, audit.AllChecks())

	switch *format {
	case "json":
		if err := report.JSON(os.Stdout, res); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	default:
		report.Text(os.Stdout, res)
	}
	if !res.Compliant {
		return 1 // CI-friendly: non-zero when non-compliant
	}
	return 0
}
