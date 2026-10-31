# Optional contained npm install runner

`toolshield.sandbox` provides an operator-invoked Docker backend for one fixed
operation: install an exact npm registry package version from a pre-cached
image, offline, with lifecycle scripts disabled. It does not run arbitrary
commands or accept host mounts, environment files, secret values, custom
entrypoints, network options or output extraction paths.

This backend is never called automatically by a hook, advisory agent, API
preview or action-policy evaluation. A SANDBOX decision in the hook continues
to deny until an operator deliberately starts an appropriate contained workflow.

## Required image

Use an operator-reviewed **Linux** image referenced as
`registry/repository@sha256:<64 lowercase hexadecimal characters>`. Tags,
local image archives and unpinned references are rejected. The image must
already exist in the local daemon; no pull or build is performed. Image-declared
`VOLUME` entries are rejected because they introduce implicit mounts.

The image must contain `/bin/sh`, `npm` on its executable search path and an
npm cache seed at `/opt/toolshield-npm-cache`, readable by UID/GID 65534. The
exact requested package and all its dependencies must already be cached.
Provision and review that image separately; this runner does not download
packages to prepare it. An incomplete cache causes an offline failure with no
network or host fallback.

Warm the seed with a real `npm install --cache /opt/toolshield-npm-cache ...`
during the image build, not `npm cache add`: the two store different registry
metadata responses, and only the install-warmed cache satisfies
`npm install --offline`. [artifacts/sandbox-image/Dockerfile](../artifacts/sandbox-image/Dockerfile)
is the reviewed example used for the live trial below.

Packages require exact versions, for example `lodash@4.17.21` or
`@scope/name@1.2.3`. Version ranges, mutable tags, git URLs, HTTP tarballs,
`file:` references and filesystem paths are rejected.

## Run and inspect

The Python API is:

```python
from toolshield.sandbox import plan_install, run_install

plan = plan_install(reviewed_image_digest, "lodash@4.17.21")
report = run_install(reviewed_image_digest, "lodash@4.17.21", timeout=60)
```

The main CLI exposes the same operation as an explicit operator command:

```powershell
# Set this to your reviewed, locally present image's actual digest first.
$toolshieldImage = 'registry.example/team/cache@sha256:REPLACE_WITH_64_LOWERCASE_HEX'
.\.venv\Scripts\python.exe -m toolshield sandbox plan --image $toolshieldImage --package lodash@4.17.21
.\.venv\Scripts\python.exe -m toolshield sandbox run --image $toolshieldImage --package lodash@4.17.21 --timeout 60
```

A plan prints the full argv for review and does not invoke Docker. A run follows these steps:

1. Inspect the locally present image and verify its digest and Linux OS.
2. Create a container under a fresh `toolshield-install-<random hex>` name,
   with pulling disabled.
3. Inspect the created container and refuse to start it if its configuration
   differs from the required restrictions.
4. Start only the fixed install command, with a 5–120 second execution timeout.
5. Remove only that generated container, including anonymous volumes, on
   success, failure or timeout. Cleanup failures are surfaced for the operator.

The fixed command is `/bin/sh -c SCRIPT toolshield-install PACKAGE@VERSION`,
where `SCRIPT` is:

```text
cp -R /opt/toolshield-npm-cache/. /npm-cache/ && exec npm install --offline --ignore-scripts --no-audit --no-fund --cache /npm-cache --logs-max 0 -- "$1"
```

The package is passed as the positional `$1` and is never interpolated into
the script; it has already passed the exact-version validator. npm silently
substitutes an empty temporary cache whenever `--cache` is not writable, so the
read-only image cache is only a seed. It is copied into a dedicated bounded
tmpfs before the install. The inspection step requires this exact entrypoint,
script and argument list.

It runs as UID/GID 65534, with network `none`, a read-only root filesystem,
all Linux capabilities dropped, no new privileges, private IPC, no host
workspace/credential mounts, no host environment passed to the container,
64 PIDs, 256 MiB memory, no additional swap, and one CPU. Persistent Docker
container logging is disabled; attached output is drained with a 64 KiB memory
limit. Application writable directories supplied by this runner are bounded
tmpfs mounts: `/tmp` at 16 MiB, `/work` at 64 MiB and the `/npm-cache` copy
at 96 MiB, all `noexec,nosuid,nodev`. The work directory is `/work`. Normal Docker runtime
metadata files and daemon-managed kernel mounts remain part of Docker itself.

The CLI uses the fixed local Docker daemon endpoint (Windows named pipe or
Linux `/var/run/docker.sock`), so `DOCKER_HOST` cannot silently redirect it to
a remote daemon. Rootless or custom socket configurations are not supported.
The selected Docker executable must be an existing absolute file; review it
and its installation permissions, because executable discovery alone cannot
prove that a binary is trustworthy. Supply the actual binary rather than a
symlink or junction.

## What the result proves

`configuration_verified` means that the Docker daemon reported the expected
restrictions before execution. `installation_succeeded` means the fixed
offline command returned zero. `kernel_isolation_verified` remains **false**:
ToolShield does not test kernel vulnerabilities, hypervisor security, Docker
daemon integrity or image contents. A hostile daemon, compromised host, or
vulnerable container runtime is outside this guarantee.

Installed files are disposable and removed with the container. This is an
inspection/contained trial, not a host-project dependency installation. It
does not assert that a package is safe or approve a subsequent unrestricted
install. Image-baked credentials or malicious image contents must be addressed
by operator review; disabling host environment forwarding cannot remove
secrets already embedded in an image. Before start, the verifier checks that
container environment entries exactly match the reviewed image environment;
extra entries are rejected. Docker client `DOCKER_*` environment overrides are
removed, and the local daemon endpoint is explicit.

If Docker is missing, the result is `UNAVAILABLE`. Mocked tests verify flags,
inspection checks and cleanup logic; they do not establish runtime availability
or live containment. A live Docker check should be reported separately with
the pinned image and daemon version used.

## Live trial — October 23–24, 2026

Docker Engine 29.6.2 (Docker Desktop, Linux engine) on this Windows 11 machine.
The image was built from `artifacts/sandbox-image/Dockerfile` (`node:22-alpine`
plus an install-warmed cache for `lodash@4.17.21`) and pushed only to a
`localhost:5000` registry to obtain a RepoDigest:
`localhost:5000/toolshield-npm-cache@sha256:aa7e9f76f759ea67a45ff618ab62a92b25c00d14f39a489235a5024a9b2ebea4`.

The first live run found a real defect that the mocked tests could not: the
runner pointed npm at the read-only image cache, npm fell back to an empty
temporary cache, and every install failed `ENOTCACHED`. The seed-copy design
above fixed it. Results after the fix, recorded in
[sandbox-live.json](../artifacts/verification/sandbox-live.json):

| Check | Result |
| --- | --- |
| Inspected configuration matched before start | Pass |
| `lodash@4.17.21` installed offline, scripts disabled | Pass, exit 0 |
| Uncached `left-pad@1.3.0` | Failed closed, `ENOTCACHED`, no registry fallback |
| Outbound network from inside (independent probe, identical flags) | `ENETUNREACH`; only `lo` present |
| Identity and privileges | UID 65534, `CapEff` 0, `NoNewPrivs` 1 |
| Root filesystem and seed cache | Read-only |
| `/work` scratch | `noexec` (script execution denied) |
| cgroup limits | `memory.max` 268435456, `pids.max` 64 |
| Generated containers | Removed after every run |

Kernel isolation is still not claimed. The probe shows the daemon applied the
requested restrictions on this host; it does not test the container runtime
against escape vulnerabilities.
