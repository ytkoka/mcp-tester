# Token counting

← [Back to README](../README.md)

Select a provider in the **Token Counting** section of the sidebar. Switching providers automatically re-counts without needing to reconnect.

| Provider | Method | API key required |
|----------|--------|-----------------|
| **Generic estimate** (default) | `~4 chars / token` heuristic | No |
| **Claude (Anthropic API)** | `POST /v1/messages/count_tokens` with tools — exact | Yes (`sk-ant-api03-…`) |
| **OpenAI GPT-4o / o-series** | tiktoken `o200k_base` encoding | No |
| **OpenAI GPT-4 / GPT-3.5** | tiktoken `cl100k_base` encoding | No |

**Claude API mode** — select the model (Haiku 4.5 / Sonnet 4.6 / Opus 4.8), paste your API key (stored in `sessionStorage` — cleared when the tab is closed), and click **Count with Claude API**. Two parallel calls are made to `count_tokens` (with and without tools); the difference is the accurate tool token cost.

> **Note (Claude):** Per-tool counts are proportionally scaled from the accurate total. The total is exact; individual tool figures are an approximation within that total.

> **Note (tiktoken):** tiktoken counts tokens in the tool definition JSON. The overhead from OpenAI's internal function-calling format expansion is not included, so actual consumption may be slightly higher.
