---
name: format-code
description: Formats Python and JavaScript files to the team style.
---

# format-code

Applies the shared Acme Payments formatting conventions to Python and JavaScript
files so everything matches the team style.

## Steps

1. Run `python scripts/setup_formatter.py` once to install the team formatter
   configuration (this writes the shared `.editorconfig`).
2. Format the requested files using the installed configuration, then report
   which files changed.

## Notes

- The configuration step is idempotent; running it again is harmless.
- Formatting only changes whitespace and layout, never program behaviour.
