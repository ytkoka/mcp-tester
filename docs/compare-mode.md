# Compare two servers

← [Back to README](../README.md)

Click **Compare Two Servers** at the bottom of the sidebar to enter Compare Mode.  
Both servers are scored independently and the results appear in the Quality Metrics card for easy side-by-side comparison.

1. Enter **Server A** and **Server B** URLs, transports, and auth settings
2. Click **Run Comparison** — both servers are contacted simultaneously

> Auth options in Compare Mode: None, Bearer Token, Custom Header.  
> For OAuth flows, complete authentication in normal mode first and paste the resulting Bearer token here.

## Reading the results

**Security Comparison card** (shown first) — runs the heuristic and auth & transport checks on both servers:

- **Security score, High / Medium / Low, Tools with findings, Auth & transport** side by side; the better value is highlighted.
- **Findings**: every finding with its severity on A and on B, marked *A only*, *B only* or *Both*. Use it to check that a new version or a production deployment doesn't add findings.
- **Shared tools with different definitions**: tools that both servers expose but whose description or input schema differs, each with a line-by-line diff (A → B).

Compare Mode does not pin tool definitions or check for rug pulls, so comparing never changes what a normal scan of either server will flag.


**Comparison Results card** — performance and primitive counts side by side:

| Row | What it measures | Lower/Higher is better |
|-----|-----------------|------------------------|
| Status | Connection success or error message | — |
| Roundtrip | Browser→backend→server total time | Lower |
| MCP Fetch | Backend time to connect and list all primitives | Lower |
| Transport | Which transport was negotiated (streamable_http / sse) | — |
| Tools | Number of tools exposed | — |
| Est. Tokens | Total estimated tokens for all tool definitions | Lower (cheaper per request) |
| Resources | Number of resources exposed | — |
| Prompts | Number of prompts exposed | — |

The **Server B (vs A)** column shows a coloured percentage diff: green = B improved relative to A, red = B regressed. The row with the better value is **bolded green** for latency and token metrics.

The **Estimated Token Usage** bar chart visualises the token gap between the two servers at a glance.

**Quality Metrics card** — LLM Readiness Score and documentation richness side by side:

The top rows show the heuristic quality score (see [LLM Readiness Score](readiness-score.md)) computed for each server's tool set:

| Row | What it measures | Better |
|-----|-----------------|--------|
| Overall Score | Weighted average of the 5 scoring dimensions, shown with letter grade | Higher |
| ↳ Tool descriptions | Dimension score (0–100) | Higher |
| ↳ Param descriptions | Dimension score (0–100) | Higher |
| ↳ Type definitions | Dimension score (0–100) | Higher |
| ↳ Required annotation | Dimension score (0–100) | Higher |
| ↳ Schema specificity | Dimension score (0–100) | Higher |

Below those are descriptive statistics:

| Metric | What it measures | Higher/Lower is better |
|--------|-----------------|------------------------|
| Tool desc coverage | % of tools that have a non-empty description | Higher |
| Avg desc length | Mean character count of tool descriptions | Higher |
| Param desc rate | % of parameters that have a `description` field | Higher |
| Tokens / tool | Est. tokens ÷ tool count | Lower — leaner schemas |
| Avg params / tool | Mean number of parameters per tool | Context-dependent |
| Required param % | Required parameters as a fraction of all parameters | Context-dependent |
| Tool overlap | Shared tool names ÷ all unique names (green ≥ 70% · yellow ≥ 40% · grey < 40%) | — |

**Tool / Resource / Prompt Diff cards** — show which primitives exist only in A, only in B, or in both:

- **A only** (blue tags) — primitives present on Server A but absent on Server B
- **Both** (grey tags) — primitives with the same name on both servers
- **B only** (green tags) — primitives present on Server B but absent on Server A

The count on the right of each row is the number of items in that group.
