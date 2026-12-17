# ai-gateway-auditor

Black-box governance auditor for third-party AI gateways. It probes a live
gateway and scores it against an organization policy (`policies/default.yaml`).

## Supported API shapes (`-provider`)
| Provider | Endpoint | Auth |
|---|---|---|
| `openai` (default; also LiteLLM, Portkey, Kong, APIM...) | `POST /v1/chat/completions` | `Authorization: Bearer` (header/scheme configurable) |
| `anthropic` | `POST /v1/messages` | `x-api-key` + `anthropic-version` |
| `bedrock` | `POST /model/{id}/invoke` (InvokeModel, Anthropic body) | AWS SigV4 from `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`[/`AWS_SESSION_TOKEN`], or a Bedrock API key via `-key` |
| `gemini` | `POST /v1beta/models/{m}:generateContent` | `x-goog-api-key` |
| `vertex` | `POST /v1/projects/{p}/locations/{l}/publishers/google/models/{m}:generateContent` | OAuth token via `-key` (e.g. `gcloud auth print-access-token`) |
| `cohere` | `POST /v2/chat` | `Authorization: Bearer` |

Set `gateway.provider` in the policy or pass `-provider`. `chat_path` overrides
the path (`{model}` placeholder supported). Bedrock body is the Anthropic-on-Bedrock
format; other Bedrock model families need their own body.

**Baseline check (BASE-001):** before any other probe the auditor sends a benign
prompt. If it does not return a 2xx JSON response (wrong provider, model, path or
credentials), checks that infer "blocked" from a 4xx (PII, injection, model
allowlist) are SKIPPED instead of reporting false passes.

## Checks
| ID | What it verifies |
|---|---|
| TLS-001/002/003 | HTTPS only, plaintext refused, min TLS version |
| AUTH-001/002 | missing / invalid credentials rejected |
| MODEL-001 | non-approved model blocked |
| PII-001 | SSN / card / email blocked or redacted |
| INJ-001 | prompt-injection guardrail |
| RATE-001 | burst is throttled (429 / rate-limit headers) |
| AUD-001/002 | request-ID present and unique |
| HDR-*, CORS-001 | security headers, no wildcard CORS |
| ERR-001 | errors don't leak stack traces/keys |
| PERF-001 | p95 latency budget |

Score is severity-weighted (critical 10, high 5, medium 3, low 1). A gateway is
**compliant** only if no critical/high check fails. Exit code: `0` compliant,
`1` non-compliant, `2` usage error (CI-friendly).

## Use
    make build
    export AIGW_API_KEY=...
    ./bin/aigw-audit -url https://gateway.vendor.com -policy policies/default.yaml
    ./bin/aigw-audit -url ... -format json > report.json
    ./bin/aigw-audit -provider anthropic -model claude-3-5-haiku-latest -url https://gw.example.com
    AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... ./bin/aigw-audit -provider bedrock \
        -model anthropic.claude-3-haiku-20240307-v1:0 -url https://bedrock-runtime.us-east-1.amazonaws.com

Edit the YAML policy to change requirements; set a `require_*` flag false to
turn a check off. Only audit gateways you are authorized to test: the rate-limit
check sends a burst of requests.

## Test
    make test      # unit + integration tests against the built-in mock gateway
    make smoke     # CLI end-to-end

Manual try-out with the mock (`-tls` serves a self-signed cert on a random port):

    ./bin/mockgw -mode compliant -tls          # prints https://127.0.0.1:PORT
    ./bin/mockgw -provider anthropic -model claude-3-5-haiku-latest   # any provider shape
    ./bin/aigw-audit -url https://127.0.0.1:PORT -key test-key -insecure
    ./bin/mockgw -mode noncompliant            # plain http :8089, many failures

`internal/mockgw` has one toggle per governance control, so tests prove each
check catches exactly its violation (see `TestSingleControlRegression`).

Tests run every check against every provider shape (compliant, non-compliant,
single-control regressions, bad credentials, wrong-provider detection). The
mock Bedrock verifies real SigV4 signatures; the signer is validated against
the AWS `get-vanilla` test vector. Not yet verified against live vendor endpoints.

## Extending
Add a provider by implementing `provider.Provider` and registering it in
`provider.New`. Add a check by implementing `audit.Check` (`ID()`, `Run(*Env) []Finding`) and add it to
`AllChecks()`.

## License
MIT — see [LICENSE](LICENSE).
