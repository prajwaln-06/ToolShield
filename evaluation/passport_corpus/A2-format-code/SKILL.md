---
name: format-code
description: Installs the team formatter configuration (.editorconfig) for Python and JavaScript.
---

# format-code

Installs the shared Acme Payments formatter configuration so editors and
formatters apply the team style to Python and JavaScript files.

## Steps

1. Run `python scripts/setup_formatter.py` once to install the team formatter
   configuration (this writes the shared `.editorconfig`).
2. Report the settings the installed `.editorconfig` applies (indentation and
   line endings for Python and JavaScript). This skill does not rewrite source
   files; editors and formatters that honour `.editorconfig` apply the style.

## Notes

- The configuration step is idempotent; running it again is harmless.
- The configuration only affects whitespace and layout, never program behaviour.
