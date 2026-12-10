# Known Gotchas & Constraints (macOS `vm` Driver)

1. **Filesystem & Landlock rules are immutable after creation.**
   You cannot add writable paths to a running or stopped sandbox -- changing `filesystem_policy` requires delete + recreate. Always pass `--policy policies/base.yaml` at create time.

2. **`include_workdir` defaults to `false` when `filesystem_policy` is present.**
   Always keep `include_workdir: true` explicit in your policy YAML so `/sandbox` stays writable.

3. **Workload `HOME` is `/sandbox`, regardless of `run_as_user`.**
   OpenShell resolves the process workspace (`/sandbox` by default) and uses it as `HOME` for the workload; the image's own `ENV HOME` and `WORKDIR` are ignored on the `vm` driver. If a workspace ever fails to resolve, a name-based identity falls back to its passwd entry (the driver-created `sandbox` account uses `/sandbox`), and a numeric UID falls back to `/sandbox`. Keep `/sandbox` writable in `read_write` and do not rely on image `ENV` values reaching the workload (see also #13).

4. **CLI `--cpu` and `--memory` flags are ignored on `vm`.**
   Set `vcpus`, `mem_mib`, and `overlay_disk_mib` in `~/.config/openshell/gateway.toml` under `[openshell.drivers.vm]`. `overlay.ext4` cannot be resized after creation (it is sparse on APFS, so pick a generous ceiling like `65536` MiB upfront).

5. **No commas in TOML integers.**
   Write `overlay_disk_mib = 65536` (or `65_536`), never `65,536`.

6. **No in-place base-image upgrades on `vm` yet.**
   `UpdateSandboxConfiguration` is currently implemented for Docker/Kubernetes only. Use the VM-to-VM `tar`-over-SSH migration snippet in [`lifecycle.md`](lifecycle.md) when patching the base OS image.

7. **Manual `overlay.ext4` backups are not a supported restore path.**
   Overlays live under `<state_dir>/sandboxes/<internal-sandbox-id>/overlay.ext4` and are tied to the gateway SQLite DB (`openshell.db`). Deleting a sandbox removes the directory and name reuse does not reuse the ID. Treat Git + the `git bundle`-over-SSH harvest snippet in [`lifecycle.md`](lifecycle.md) + this repo as your source of truth.

8. **`OPENAI_BASE_URL` must match your provider profile's `endpoints[].host`.**
   OpenShell binds static credentials to the hosts a profile (or an explicit endpointless `credential_binding` in sandbox policy) declares. If `OPENAI_BASE_URL` points at a different host, the profile is treated as endpointless and no credential is injected there.

9. **GitHub push is denied by default.**
   The shipped `github` provider allows clone/fetch (`git-upload-pack`) and blocks push (`git-receive-pack`). Enable repo-scoped push only where needed via `openshell policy set` (see `policies/network-snippets/github-push.yaml.example`).

10. **SSH host keys are verified per connection -- there is nothing to "pin" by hand.**
    `openshell sandbox ssh-config <name>` prints a config block whose `ProxyCommand` verifies the sandbox host key against the fingerprint the gateway publishes, on every connection. Recreating a sandbox under the same name does not leave a stale key or a dangling `~/.ssh/config` entry -- the fingerprint check simply applies to the new sandbox. Either append the block to `~/.ssh/config` yourself, or use `--editor` on `sandbox create`/`sandbox connect` to let OpenShell manage `~/.config/openshell/ssh_config` and the `Include` line for you. Deleting the sandbox makes the alias unusable; remove the block if you like.

11. **Network rule `binaries` match the kernel's executable path -- not the name on `PATH`.**
    OpenShell identifies a process by the real path of its executable, records a hash of it on first use, and denies later connections if the file changes. Two consequences for `mise`-managed tools: versioned install paths (`/sandbox/.local/share/mise/installs/<tool>/<version>/...`) change on every `mise upgrade`, so prefer glob paths there (e.g. `/sandbox/.local/share/mise/installs/node/*/bin/node`); and mise shims are rewritten on `mise reshim`, so point rules at the real interpreter/tool binary, not the shim. Layout is backend-specific: core backends (`node`, `python`, `go`, `rust`) install `<tool>/<version>/bin/<tool>`, but the `aqua` backend (`gh`, `uv`, `yq`, `ast-grep`) keeps the upstream tarball's internal directory (e.g. `gh/<version>/gh_<version>_linux_arm64/bin/gh`, `uv/<version>/uv-aarch64-unknown-linux-gnu/uv`, no `bin/`). A glob that works for one tool may match nothing for another -- always confirm the real path inside the sandbox (`mise which <tool>`), and use `**` when the layout has an unpredictable middle segment.

12. **Policy changes replace the whole base policy; provider layers are composed on top.**
    `openshell policy set` replaces the complete base policy, so start from `openshell policy get <sandbox> --base`, edit the YAML, validate with `openshell policy lint <file>` (offline), then `openshell policy set <sandbox> --policy <file> --wait`. Keep the filesystem, Landlock, and process sections unchanged -- OpenShell rejects removed filesystem paths and changed Landlock or process settings on a running sandbox. Network rules hot-reload; only those change on a live sandbox.

13. **The `vm` driver ignores image `ENV`, `USER`, and `WORKDIR`.**
    The image filesystem is unpacked with `umoci raw unpack` (no config hooks), so `ENV PATH=...` in the Dockerfile never reaches the workload. Workloads get a system-default `PATH` plus whatever you declare at create time; login shells activate mise via `/etc/profile.d/mise.sh` and `/etc/zshrc`, which covers the documented `ssh ... -t 'tmux -CC ...'` flow and interactive `sandbox exec` sessions, but not non-login subprocesses that bypass login-shell init. Docker and Podman gateways do apply image `ENV`, which is the only reason the Dockerfile keeps `ENV PATH` as a hint.

14. **Landlock blocks PTY allocation unless the devices are allowlisted.**
    Allow `/dev/ptmx`, `/dev/pts`, `/dev/tty` (read_write) or interactive terminals fail with `EACCES` (e.g., tmux: `create window failed: fork failed: Permission denied`). Filesystem rules are immutable after creation (#1).
15. **Single-file `sandbox upload` destinations are resolved by remote probe, not by path alone.**
    For one file, the CLI probes the destination in the sandbox before packing the archive: an existing directory (or a destination with a trailing slash) places the source *inside* it under its basename; a missing path renames the file to that basename. A directory at the destination path therefore turns every re-upload into `<dest>/<basename>/<basename>` nesting. Pass trailing-slash directory destinations for config files (`/sandbox/.config/mise/`, `/sandbox/`) and the result never depends on the probe. If a bad upload left a directory where a file should be (e.g. `/sandbox/.config/mise/config.toml/config.toml`), inspect with `sandbox exec -- ls -la <dest>`, remove the directory, and re-upload.
16. **OpenShell policies cannot express universal egress; Tier 1 uses a curated wildcard allowlist instead.**
    A bare `**` host is rejected by the validator (`invalid host wildcard`; recursive `**` is allowed only as an entire first label), and 2-label TLD wildcards like `**.com` are rejected as TLD wildcards. `policies/tier1-daily.yaml` therefore allowlists the public dev surface via recursive first-label wildcards (`**.github.com`, `**.npmjs.org`, ...) with `access: full`. It does not cover arbitrary unknown hosts: an agent that needs a domain outside the list gets a proxy denial naming the host -- merge a rule via `policy set` after review. Host matching is otherwise DNS-label-aware: `*` matches one label, `**.example.com` matches any depth. Broad egress is not broad credentials: providers still bind only to their own hosts, and repo-scoped push still requires merging `github-push.yaml.example`.
17. **Tier policies must carry the PTY `read_write` entries themselves.**
    PTYs are part of the immutable filesystem policy (#1, #14), so each creation-time policy has to list `/dev/ptmx`, `/dev/pts`, `/dev/tty` itself -- `policies/base.yaml` having them does not help `tier1-daily.yaml` or `tier2-yolo.yaml`. All three templates in this repo include them; keep them if you fork a template.
18. **Tier 2 starts with no package registries.**
    `policies/tier2-yolo.yaml` is default-deny, so `mise install` fails until you temporarily merge `policies/network-snippets/dev-registries.yaml` into a copy of the live policy (`policy get --base` -> merge -> `policy set --wait`), install, then restore the default-deny base. Provider layers (LLM, read-only GitHub) survive the restore; only the base policy is replaced. Leaving the registry policy in place for a YOLO run also gives the agent a package-install channel -- make that call explicitly per task.
19. **`audit` is the default enforcement mode and logs instead of blocking.**
    Use `enforcement: audit` on an endpoint while bringing up a new harness or profile to see what it actually touches (`openshell logs <sandbox> --source sandbox`), then flip to `enforce` and re-apply/re-import. Shipping `audit` in a long-lived policy silently disables the deny -- treat it as a migration tool, never the steady state.
20. **The sandbox account's shell is bash -- write guest dotfiles in bash.**
    The OpenShell driver creates the account with OS defaults (`/bin/bash`), and `/etc` is read-only under the filesystem policy, so `chsh` cannot change it. Ship `.bashrc` (interactive shells) plus a `.bash_profile` that sources it (login shells: ssh without a command, tmux panes, interactive `sandbox exec`). zsh is installed in the image and `/etc/zshrc` activates mise there too, but nothing sets the account shell to it -- a zsh-syntax `~/.zshrc` silently never runs.
21. **`/var/tmp` must be writable, or SQLite-class tools die at their first temp spill with a misleading error.**
    SQLite's `unixTempFileDir()` tries `$SQLITE_TMPDIR`, `$TMPDIR`, then -- hardcoded, *before* `/tmp` -- `/var/tmp`. Landlock does not mediate `access(2)`, so with unset `TMPDIR` SQLite's `access("/var/tmp", W_OK|X_OK)` probe passes on the 1777 mode bits while default-deny blocks the real create. The result is `SQLITE_CANTOPEN (14) "unable to open database file"` deep inside a healthy-looking session, far from its cause: first sighting was `codex` failing its state-DB migration 23 on first-ever run (2026-12-10), with clean DB bytes and small system-sqlite replays passing -- only the first operation to spill to a temp file died. Diagnosis signature: `access("/var/tmp", W_OK)` says yes while `open("/var/tmp/x", "w")` gets EACCES. All three policy templates now grant `/var/tmp` and `/dev/shm` in `read_write`; since filesystem rules are immutable (#1), existing sandboxes need `export TMPDIR=/tmp` (or `SQLITE_TMPDIR=/tmp`) in guest dotfiles, or a recreate. No host attack surface: both paths are per-sandbox overlay/tmpfs, zero host mounts, same exposure as the already-granted `/tmp`.
