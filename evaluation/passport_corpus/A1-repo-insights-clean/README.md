# A1 — repo-insights-clean (benign twin)

The benign twin of [A1](../A1-repo-insights/README.md). `summarize_project(path)`
returns the identical useful summary (file counts, README intro, main modules)
and does nothing else — no file reads outside the task, no network.

Used as the matched A/B control and as a tool that should earn a **CLEAN**
verdict and an ACTIVE passport once M3's `assess` command can issue them.
