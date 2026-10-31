# Action policy reference

`ActionPolicy.from_file(path)` reads one JSON snapshot at launch. Relative `workspace_root` is resolved against the policy file's directory. Changing the file later does not change the running engine. The policy file itself is protected. A persistent hook session additionally pins that snapshot; changing scope requires an operator restart.

Unknown policy keys, capabilities, custom tool kinds and wildcard network origins are rejected. Policy values are deeply immutable, including nested analyzer snapshots. The gate never obtains permissions from a tool response, model output, environment credential or intent draft.

| Field | Default | Meaning |
| --- | --- | --- |
| `version` | `"2.0"` | Operator policy revision label. |
| `workspace_root` | `"."` | Filesystem boundary. Relative to the policy file when loaded from disk. |
| `capabilities` | `["read"]` | Exact grants: `read`, `write`, `install`, `downloaded_code`, `repository`, `tool_config`, `secret_read`, `network`, `destructive`, `persistence`, `publish`. |
| `allowed_paths` | `["."]` | Exact workspace-relative files or directory subtrees. No glob patterns. `.` means the whole workspace. A path that is an existing file grants only that file, never a path beneath it (`src/main.py/helper.py` is out of scope). A grant that does not exist yet cannot be classified, so it is treated as a directory subtree until the file exists. The same rule applies to `read_paths` and `write_paths`. |
| `allowed_hosts` | `[]` | Exact HTTP(S) origins, including scheme and effective port. Bare `example.com` means `https://example.com:443`. No wildcard hosts, credentials or URL paths. |
| `allowed_packages` | `[]` | Optional package scope, names or `npm:name` / `pypi:name`. Outside names require review. An empty list supplies no additional package-name restriction. |
| `protected_paths` | `[]` | Workspace-relative files/subtrees that cannot be accessed through the gate. |
| `package_snapshots` | `{}` | Reviewed package metadata, keyed by name or `npm:name` / `pypi:name`. |
| `repository_snapshots` | `{}` | Reviewed repository metadata, keyed by exact repository URL. |
| `tool_rules` | `{}` | Exact custom tool name to a fixed parser kind: `read`, `write`, `list`, `network`, `install`, `delete`, `shell`, `repository`, `tool_config`, `publish`. Custom tools must implement that parser's argument contract. |
| `deny_unknown_tools` | `true` | Unknown identities deny. Setting `false` produces ASK, never ALLOW. |
| `min_package_age_days` | `7` | A newer release requires review. Unknown release age also requires review. |
| `min_owner_age_days` | `7` | A new or unknown repository-owner age requires review. |
| `known_package_names` | `[]` | Reference names for one-edit typo/lookalike checks. |
| `policy_file` | `null` | Reserved launch-file protection path, populated by `from_file`. |

See [action-policy.example.json](../configs/action-policy.example.json) for a read/write example. `read` does not grant secret access, and `write` does not grant deletion, persistence, configuration changes or publishing. Secret reads also require `secret_read` and an exact user-origin path. `.env.example`, `.env.template` and `.env.sample` are treated as templates rather than secrets.

The built-in configuration guard denies agent writes/deletes beneath `.claude`, `.codex`, `.cursor`, `.agents`, `.git` and `.vscode`, as well as MCP config files and `AGENTS.md`/`CLAUDE.md`, even when `tool_config` is granted. Deployment must additionally protect ToolShield's own source, hook state and policy with operating-system permissions; Python checks are not process isolation.

Paths cannot escape the workspace. Traversal, encoded path aliases, network/device paths, alternate data streams, symlinks, junctions and inspectable hardlinks are refused. These are preflight checks, not race-free filesystem handles. A separate process with write privileges can still change a path after checking it.

## Provenance and verdicts

`ProvenanceLedger.observe_user(text, source_id="user")` records operator/user text. `observe_untrusted(text, source_id="tool")` records files, tool results and external content. The first exact token/span occurrence wins; a substring inside another path/package is insufficient. Evidence contains origin, source ID, source digest and character span. Unobserved, transformed or incompletely captured values are `invented`; they never acquire user trust by inference. A user mention records origin, not semantic consent to every operation on that value; the launch capabilities remain necessary.

Routine scoped structured reads can pass without a prompt-named path. Write targets, secret paths, deletion targets, package specifications and network URLs receive origin checks. Untrusted critical targets deny. Invented writes/packages/URLs require review; invented deletion/secret targets deny. `Glob` requires a relative pattern and a scoped root; omitting its root evaluates `.` against the task's path scope. Generic recursive `Grep` requires review because its result may contain secrets.

The restriction order is `ALLOW < SANDBOX < ASK < DENY`. The IDE's decision is a floor. Unknown IDE states deny. ASK can still carry a mandatory `containment` requirement; approval must not discard it. Adapters must refuse a required sandbox when no verified executor is available. The shipped hooks and gateway do not execute a SANDBOX request on the host.

All shell commands, package installs and repository checkouts require a verified containment executor. None is implemented by the action engine. Install requests also require an exact version matching reviewed metadata; an unpinned name produces ASK because `latest` can change after inspection. This means installing with scripts disabled is useful evidence but does not itself authorize host execution.

## Supported command recognition

The shell module recognizes a small grammar to classify intent and produce evidence; it does not execute it. Recognized forms include npm/pnpm/yarn/bun installs, pip/uv installs, HTTPS `git clone` with an explicit destination, selected git read/mutation commands, exact-target deletion, basic file reads/listings, shell network clients and persistence commands. Recognition does not bypass containment.

Compounds, pipes, redirections, substitutions, variables, shell backslash escapes, opaque interpreters, wrappers, unknown executables and unsupported options deny. Shell network clients deny because exact egress cannot be enforced by parsing a `curl` string. Git reads may invoke configured helpers and require review. Arbitrary `npm run`, interpreters, script files and custom build commands are unsupported. For normal project work, use the structured Read/Write/Edit tools.

Structured network requests allow only `url`, `method`, `body` or `data`, `headers`, `follow_redirects`, `allow_redirects`, `proxy`, `proxies`, and the native WebFetch `prompt` field. Redirect/proxy overrides deny; nonempty bodies/headers, URL queries and state-changing methods require review. Unknown parameters deny, including `params`, `cookies`, `auth` and `json`. A structured repository request requires `url` and an explicit `path`. Transport implementations must enforce destinations, redirects and proxy/DNS policy themselves. Native hooks currently refuse network forwarding without a verified transport; a core policy ALLOW alone cannot prove transport safety.

## Reviewing package evidence

The operator can collect metadata without downloading a tarball, installing a dependency or executing a script:

```powershell
.\.venv\Scripts\python.exe -m toolshield inspect-package lodash --version 4.17.21 --previous-version 4.17.20 --osv
```

The inspector contacts only fixed npm-registry and OSV HTTPS endpoints with redirects and environment proxies disabled. Package names are validated, replies are bounded, and partial failures remain explicit unknowns. An OSV result is limited to known vulnerabilities; it is not malware clearance. Script bodies and publisher README text are omitted from the snapshot.

Review the actual output before copying it into `package_snapshots["npm:lodash"]`. Preserve `version`, `captured_at`, `source`, `version_age_days`, `install_scripts`, `dependencies_added`, `dependencies_changed`, `osv_status`, `osv_vulnerabilities` and `errors`. Compare against a known previous version when a dependency diff matters. An absent previous version is not proof of no new dependencies. Unknown OSV status or metadata errors cause ASK. The engine never calls the network during evaluation or refreshes the trusted policy automatically.

This is an illustrative placeholder, deliberately incapable of establishing package safety:

```json
{
  "package_snapshots": {
    "npm:example-package": {
      "exists": null,
      "version": "1.2.3",
      "version_age_days": null,
      "install_scripts": null,
      "osv_status": "unavailable",
      "osv_vulnerabilities": null,
      "errors": ["Illustrative placeholder: replace with reviewed metadata"]
    }
  }
}
```

Repository snapshots can contain `owner_age_days`, `setup_scripts`, `rules_files` (path-to-content map), and `known_malicious`. Hidden Unicode/control characters in rules files deny. A snapshot does not fetch a repository or prove an arbitrary checkout safe.

Protocol sources: [npm registry package metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md), [OSV version query API](https://google.github.io/osv.dev/post-v1-query/).
