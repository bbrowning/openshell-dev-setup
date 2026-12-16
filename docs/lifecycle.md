# Sandbox Lifecycle & Patching

This page covers routine operations for a known sandbox. When following the ODS managed model, the
logical name selects the record, while every mutation is revalidated against that record's exact
gateway instance ID. There may be any number of tier1 sandboxes.

## Daily `stop` / `start`

OpenShell's `vm` driver persists each sandbox's writable state in `overlay.ext4` and retains its resolved `UID:GID` across restarts. Explicitly stopped sandboxes stay stopped across gateway restarts.

Because the guest flush during `openshell sandbox stop` is best-effort (~3 s window), run `sync` before stopping:

```zsh
openshell sandbox exec -n <gateway-name> -- sync
openshell sandbox stop <gateway-name>

# later:
openshell sandbox start <gateway-name>
ssh <ssh-host> -t 'tmux -CC new -A -s dev'
```

## Patching Userland Tools (Weekly / As Needed)

Language runtimes, `uv`, `gh`, and coding harnesses live in writable `/sandbox` under `mise`. Patch them in place without touching the base image:

```bash
# Inside the sandbox (registry egress is baked into policies/tier1.yaml -- docs/tier1.md section 3)
mise upgrade
```

> **Note:** OpenShell records a hash of each executable the first time it takes part in a connection, and denies later connections if the file changes. After `mise upgrade`, re-check any network rules whose `binaries` name a same-path executable, or list versioned install globs such as `/sandbox/.local/share/mise/installs/node/*/bin/node` instead. See [`gotchas.md`](gotchas.md).

## Replacing a Managed Sandbox

Base-image updates, profile updates, and capacity changes use the named replacement workflow in
[`tier1-migration.md`](tier1-migration.md). In summary: rename the old logical record to a retired
name, create a fresh target under the original logical name, restore the verified backup, verify the
new sandbox, and only later delete the retired record using its exact instance ID.

## Reconnects After Mac Sleep/Wake

Raw `ssh` connections via `openshell sandbox ssh-config` use `ServerAliveInterval 15` and `ServerAliveCountMax 3` (~45 s dead-peer detection). If your laptop sleeps and drops the SSH relay, your `tmux` server stays alive inside the guest -- just re-run the `ssh ... -t 'tmux -CC new -A -s dev'` one-liner to reattach cleanly. (`openshell sandbox connect <name>` also works and retries transient transport failures for up to 60 seconds.)

## Tier 2 lifecycle (draft)

Spin-up, harvest, and destroy for Tier 2 blast chambers live in [`docs/tier2.md`](tier2.md) (draft -- untested).
