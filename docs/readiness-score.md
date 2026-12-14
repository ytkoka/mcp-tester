# LLM Readiness Score

← [Back to README](../README.md)

After connecting, a **LLM Readiness Score** card appears automatically below the Token Summary. It evaluates how well-defined the server's tools are for any LLM — before you run a single query.

## Scoring dimensions

| Dimension | Weight | What is measured |
|-----------|--------|-----------------|
| Tool descriptions | 20% | Character length of each tool's description (0 pts if absent, up to 100 pts for 200+ chars) |
| Param descriptions | 25% | % of parameters that have a non-empty `description` field |
| Type definitions | 25% | % of parameters with an explicit `type`; bonus for `enum`, `format`, `pattern`, range constraints |
| Required annotation | 15% | Whether the `required` array is present and correctly marks some (not all) params as mandatory |
| Schema specificity | 15% | % of parameters that carry at least one constraint (`enum`, `format`, `pattern`, min/max, etc.) |

Each dimension scores 0–100. The **Overall Score** is the weighted average.

## Grades

| Grade | Score | Meaning |
|-------|-------|---------|
| A | 90–100 | LLM-ready — definitions are thorough and unambiguous |
| B | 75–89 | Good — minor gaps, Claude will generally use tools correctly |
| C | 60–74 | Adequate — some descriptions or types are missing |
| D | 45–59 | Needs improvement — Claude may struggle to choose the right tool or arguments |
| F | < 45 | Poor — definitions are too sparse for reliable use |

## Color coding

- Bar color: green ≥ 75 · yellow ≥ 50 · red < 50
- Warning tags appear at the bottom of the card for actionable issues:
  - *N tools missing description*
  - *N tools have untyped parameters*
  - *N tools have undescribed parameters*
  - *N tools missing required annotation*
