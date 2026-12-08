# Known Gotchas & Constraints (macOS `vm` Driver)

1. **Filesystem & Landlock rules are immutable after creation.**
   You cannot add writable paths to a running or stopped sandbox—changing `filesystem_policy` requires delete + recreate. Always pass `--policy policies/base.yaml` at create time.

2. **`include_workdir` defaults to `false` when `filesystem_policy` is present.**
   Always keep `include_workdir: true` explicit in your policy YAML so `/sandbox` stays writable.

3. **Workload `HOME` depends on `run_as_user`.**
   - Symbolic user (`run_as_user: sandbox`) → `HOME=/home/sandbox` (not writable under OpenShell's restrictive default policy unless granted in `read_write`).
   - Numeric UID (`run_as_user: 1000`) → `HOME=/sandbox`.
   This repo standardizes on `run_as_user: sandbox` with both `/home/sandbox` and `/sandbox` explicitly in `read_write`.

4. **CLI `--cpu` and `--memory` flags are ignored on `vm`.**
   Set `vcpus`, `mem_mib`, and `overlay_disk_mib` in `~/.config/openshell/gateway.toml` under `[openshell.drivers.vm]`. `overlay.ext4` cannot be resized after creation (it is sparse on APFS, so pick a generous ceiling like `65536` MiB upfront).

5. **No commas in TOML integers.**
   Write `overlay_disk_mib = 65536` (or `65_536`), never `65,536`.

6. **No in-place base-image upgrades on `vm` yet.**
   `UpdateSandboxConfiguration` is currently implemented for Docker/Kubernetes only. Use `./scripts/refresh` for VM-to-VM migration when patching the base OS image.

7. **Manual `overlay.ext4` backups are not a supported restore path.**
   Overlays live under `<state_dir>/sandboxes/<internal-sandbox-id>/overlay.ext4` and are tied to the gateway SQLite DB (`openshell.db`). Deleting a sandbox removes the directory and name reuse does not reuse the ID. Treat Git + `./scripts/harvest` + this repo as your source of truth.

8. **`OPENAI_BASE_URL` must match your provider profile's `host`.**
   If an agent points `OPENAI_BASE_URL` at a different host than the profile declares, OpenShell treats it as endpointless and will not inject the API key.

9. **GitHub push is denied by default.**
   The shipped `github` provider allows clone/fetch (`git-upload-pack`) and blocks push (`git-receive-pack`). Enable repo-scoped push only where needed via `openshell policy set`.

10. **Recreating a sandbox changes its SSH host key.**
    `./scripts/create` writes each sandbox's SSH block to `~/.ssh/openshell.d/<name>.<workspace>.conf` so recreating a sandbox cleanly replaces the pinned key without leaving stale entries in `~/.ssh/config`.
