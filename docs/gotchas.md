# Known Gotchas & Constraints (macOS `vm` Driver)

1. **Filesystem & Landlock rules are immutable after creation.**
   You cannot add writable paths to a running or stopped sandbox -- changing `filesystem_policy` requires delete + recreate. Always pass `--policy policies/base.yaml` at create time.

2. **`include_workdir` defaults to `false` when `filesystem_policy` is present.**
   Always keep `include_workdir: true` explicit in your policy YAML so `/sandbox` stays writable.

3. **Workload `HOME` depends on `run_as_user`.**
   - Symbolic user (`run_as_user: sandbox`) -> `HOME=/home/sandbox` (not writable under OpenShell's restrictive default policy unless granted in `read_write`).
   - Numeric UID (`run_as_user: 1000`) -> `HOME=/sandbox`.
   This repo standardizes on `run_as_user: sandbox` with both `/home/sandbox` and `/sandbox` explicitly in `read_write`.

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
    OpenShell identifies a process by the real path of its executable, records a hash of it on first use, and denies later connections if the file changes. Two consequences for `mise`-managed tools: versioned install paths (`/home/sandbox/.local/share/mise/installs/<tool>/<version>/...`) change on every `mise upgrade`, so prefer glob paths there (e.g. `/home/sandbox/.local/share/mise/installs/node/*/bin/node`); and mise shims are rewritten on `mise reshim`, so point rules at the real interpreter/tool binary, not the shim. Confirm paths with `readlink -f` or `mise which <tool>` inside the sandbox.

12. **Policy changes replace the whole base policy; provider layers are composed on top.**
    `openshell policy set` replaces the complete base policy, so start from `openshell policy get <sandbox> --base`, edit the YAML, validate with `openshell policy lint <file>` (offline), then `openshell policy set <sandbox> --policy <file> --wait`. Keep the filesystem, Landlock, and process sections unchanged -- OpenShell rejects removed filesystem paths and changed Landlock or process settings on a running sandbox. Network rules hot-reload; only those change on a live sandbox.
