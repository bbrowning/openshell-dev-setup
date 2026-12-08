# Sandbox Lifecycle & Patching

## Daily `stop` / `start`

OpenShell's `vm` driver persists each sandbox's writable state in `overlay.ext4` and retains its resolved `UID:GID` across restarts. Explicitly stopped sandboxes stay stopped across gateway restarts.

Because the guest flush during `openshell sandbox stop` is best-effort (~3 s window), run `sync` before stopping:

```zsh
openshell sandbox exec -n tier2-work -- sync
openshell sandbox stop tier2-work

# later:
openshell sandbox start tier2-work
ssh openshell-tier2-work.default -t 'tmux -CC new -A -s dev'
```

## Patching Userland Tools (Weekly / As Needed)

Language runtimes, `uv`, `gh`, and coding harnesses live in writable `/home/sandbox` under `mise`. Patch them in place without touching the base image:

```bash
# Inside the sandbox (with dev-registry egress temporarily enabled)
mise upgrade
```

> **Note:** OpenShell records a hash of each executable the first time it takes part in a connection, and denies later connections if the file changes. After `mise upgrade`, re-check any network rules whose `binaries` name a same-path executable, or list versioned install globs such as `/home/sandbox/.local/share/mise/installs/node/*/bin/node` instead. See [`gotchas.md`](gotchas.md).

## Patching the Base OS Image (Monthly / On OS CVEs)

The macOS `vm` driver does not currently implement `UpdateSandboxConfiguration` (`enable_sandbox_updates`), so base-image updates require creating a new sandbox.

Stream `/home/sandbox` (and optionally `/sandbox`) directly VM-to-VM over SSH -- the bytes never touch macOS APFS:

```zsh
# 1. Create the replacement sandbox alongside the old one
openshell sandbox create --name tier2-work-v2 --detach \
  --policy policies/base.yaml \
  --from <your-registry>/openshell-dev-base:latest
openshell sandbox ssh-config tier2-work-v2 >> ~/.ssh/config

# 2. Stream /home/sandbox (excluding .cache) over SSH; add /sandbox if you use it
ssh openshell-tier2-work.default 'tar -C /home/sandbox --exclude=.cache -czf - .' \
  | ssh openshell-tier2-work-v2.default 'tar -C /home/sandbox -xzf -'
# ssh openshell-tier2-work.default 'tar -C /sandbox -czf - .' \
#   | ssh openshell-tier2-work-v2.default 'tar -C /sandbox -xzf -'

openshell sandbox exec -n tier2-work-v2 -- sync
```

Next steps:

1. Re-attach any providers (LLM, GitHub) and hot-reload network policies on `tier2-work-v2` (`openshell sandbox provider attach <name> ...` / `openshell policy set ... --wait`).
2. Connect and verify: `ssh openshell-tier2-work-v2.default -t 'tmux -CC new -A -s dev'`.
3. Once verified, remove the old sandbox: `openshell sandbox stop tier2-work && openshell sandbox delete tier2-work`. The old sandbox stays intact as an instant rollback until you do.

## Harvesting Commits from a Tier 2 Sandbox into Tier 1

Stream a git bundle over SSH -- zero host bind mounts, zero temp files on macOS APFS:

```zsh
SRC_HOST=openshell-tier2-exp.default
DST_HOST=openshell-tier1-dev.default
REPO=/sandbox/my-repo   # adjust to where the repo lives in each sandbox

ssh "$SRC_HOST" "git -C $REPO bundle create - HEAD" \
  | ssh "$DST_HOST" "set -e
      TMP=\$(mktemp /tmp/harvest.XXXXXX.bundle)
      trap 'rm -f \"\$TMP\"' EXIT
      cat > \"\$TMP\"
      git -C $REPO fetch \"\$TMP\" HEAD:refs/heads/harvest/tier2-exp"
```

The bundle lands in the Tier 1 repo as `refs/heads/harvest/tier2-exp` -- nothing is merged or checked out automatically. Inspect it there:

```zsh
ssh "$DST_HOST" "git -C $REPO log --stat refs/heads/harvest/tier2-exp"
```

To harvest a branch other than `HEAD`, replace `HEAD` in both commands with the branch name (e.g. `feature/fix`) and use a ref like `refs/heads/harvest/tier2-exp/feature-fix` (slashes in the source branch don't need escaping inside the refspec's source side, but keep the destination side simple).

## Reconnects After Mac Sleep/Wake

Raw `ssh` connections via `openshell sandbox ssh-config` use `ServerAliveInterval 15` and `ServerAliveCountMax 3` (~45 s dead-peer detection). If your laptop sleeps and drops the SSH relay, your `tmux` server stays alive inside the guest -- just re-run the `ssh ... -t 'tmux -CC new -A -s dev'` one-liner to reattach cleanly. (`openshell sandbox connect <name>` also works and retries transient transport failures for up to 60 seconds.)
