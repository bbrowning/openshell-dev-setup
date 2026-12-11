# Sandbox Lifecycle & Patching

## Daily `stop` / `start`

OpenShell's `vm` driver persists each sandbox's writable state in `overlay.ext4` and retains its resolved `UID:GID` across restarts. Explicitly stopped sandboxes stay stopped across gateway restarts.

Because the guest flush during `openshell sandbox stop` is best-effort (~3 s window), run `sync` before stopping:

```zsh
openshell sandbox exec -n tier1 -- sync
openshell sandbox stop tier1

# later:
openshell sandbox start tier1
ssh openshell-tier1.default -t 'tmux -CC new -A -s dev'
```

## Patching Userland Tools (Weekly / As Needed)

Language runtimes, `uv`, `gh`, and coding harnesses live in writable `/sandbox` under `mise`. Patch them in place without touching the base image:

```bash
# Inside the sandbox (registry egress is baked into policies/tier1.yaml -- docs/tier1.md section 3)
mise upgrade
```

> **Note:** OpenShell records a hash of each executable the first time it takes part in a connection, and denies later connections if the file changes. After `mise upgrade`, re-check any network rules whose `binaries` name a same-path executable, or list versioned install globs such as `/sandbox/.local/share/mise/installs/node/*/bin/node` instead. See [`gotchas.md`](gotchas.md).

## Patching the Base OS Image (Monthly / On OS CVEs)

The macOS `vm` driver does not currently implement `UpdateSandboxConfiguration` (`enable_sandbox_updates`), so base-image updates require creating a new sandbox.

Stream `/sandbox` directly VM-to-VM over SSH -- the bytes never touch macOS APFS:

```zsh
# 1. Create the replacement sandbox alongside the old one, with the SAME tier
#    policy (its network rules carry over; nothing to re-apply afterwards)
openshell sandbox create --name tier1-v2 --detach \
  --policy policies/tier1.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest
openshell sandbox ssh-config tier1-v2 >> ~/.ssh/config

# 2. Stream /sandbox (excluding .cache) over SSH
ssh openshell-tier1.default 'tar -C /sandbox --exclude=.cache -czf - .' \
  | ssh openshell-tier1-v2.default 'tar -C /sandbox -xzf -'

openshell sandbox exec -n tier1-v2 -- sync
```

Next steps:

1. Re-attach your providers (LLM, GitHub): `openshell sandbox provider attach tier1-v2 <name> --wait`. The network policy is already correct -- the replacement was created from the same `policies/tier1.yaml`.
2. Connect and verify: `ssh openshell-tier1-v2.default -t 'tmux -CC new -A -s dev'`.
3. Once verified, remove the old sandbox: `openshell sandbox stop tier1 && openshell sandbox delete tier1`. The old sandbox stays intact as an instant rollback until you do.

## Reconnects After Mac Sleep/Wake

Raw `ssh` connections via `openshell sandbox ssh-config` use `ServerAliveInterval 15` and `ServerAliveCountMax 3` (~45 s dead-peer detection). If your laptop sleeps and drops the SSH relay, your `tmux` server stays alive inside the guest -- just re-run the `ssh ... -t 'tmux -CC new -A -s dev'` one-liner to reattach cleanly. (`openshell sandbox connect <name>` also works and retries transient transport failures for up to 60 seconds.)

## Tier 2 lifecycle (draft)

Spin-up, harvest, and destroy for Tier 2 blast chambers live in [`docs/tier2.md`](tier2.md) (draft -- untested).
