# Sandbox Lifecycle & Patching

## Daily `stop` / `start`

OpenShell's `vm` driver persists each sandbox's writable state in `overlay.ext4` and retains its resolved `UID:GID` across restarts. Explicitly stopped sandboxes stay stopped across gateway restarts.

Because the guest flush during `openshell sandbox stop` is best-effort (~3 s window), run `sync` before stopping:

```zsh
just stop tier2-work
# later:
just start tier2-work
just ssh tier2-work
```

## Patching Userland Tools (Weekly / As Needed)

Language runtimes, `uv`, `gh`, and coding harnesses live in writable `/home/sandbox` under `mise`. Patch them in place without touching the base image:

```bash
# Inside the sandbox (with dev-registry egress temporarily enabled)
mise upgrade
```

## Patching the Base OS Image (Monthly / On OS CVEs)

The macOS `vm` driver does not currently implement `UpdateSandboxConfiguration` (`enable_sandbox_updates`), so base-image updates require creating a new sandbox.

Use `./scripts/refresh` to stream `/home/sandbox` (and optionally `/sandbox`) directly VM-to-VM over SSH through Tier 0 RAM:

```zsh
./scripts/refresh tier2-work tier2-work-v2 \
  --from <your-registry>/openshell-dev-base:latest \
  --policy policies/base.yaml \
  --include-sandbox-dir
```

The old sandbox stays intact as an instant rollback until you verify the new one and delete the old one.

## Reconnects After Mac Sleep/Wake

Raw `ssh` connections via `openshell sandbox ssh-config` use `ServerAliveInterval 15` and `ServerAliveCountMax 3` (~45 s dead-peer detection). If your laptop sleeps and drops the SSH relay, your `tmux` server stays alive inside the guest—just re-run `./scripts/ssh <name>` to reattach cleanly.
