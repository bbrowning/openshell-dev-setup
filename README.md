# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver, while keeping everything here portable to any OpenShell gateway.

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** The OS layer (base image, base policy, guest adapter, guest files, providers) lives in [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog), digest-pinned by catalog installs. Fast-moving language runtimes and coding harnesses live in writable `/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Native terminal workflow:** Connects via `openshell sandbox ssh-config` + `tmux -CC`, with a managed SSH fragment (`ods sandbox ssh-config --write`) tracking each managed sandbox's logical name.
- **Explicit `openshell` commands, narrow operator UX:** `ods` only automates reviewed command sequences under the contracts defined in [`docs/ods.md`](docs/ods.md); it never becomes a generic `openshell` proxy, accepts no host paths for sandbox content, and never mutates foreign sandboxes. Every mutation targets an exact gateway instance ID — never a bare name, prefix, role, or tier.

## Repository Layout

```text
openshell-dev-setup/
|-- Cargo.toml                 # `ods` Rust CLI
|-- Cargo.lock
|-- src/                       # `ods` implementation
|-- tests/
|-- gateway/
|   |-- macos-vm/                # Apple Silicon MicroVM gateway.toml.example & setup guide
|   `-- remote-or-linux/         # Using this repo against a remote/Linux/K8s gateway
`-- docs/
    |-- ods.md                  # `ods` model, safety invariants, backup/restore contracts
    `-- TODO.md                 # Sketch for in-place policy-only upgrades
```

Sandbox templates (base image, policies, guest files, provider profiles) live in the catalog repo: [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog). This repository contains the `ods` host-side manager and the gateway setup guides only.

## Quickstart

### 1. Configure your gateway

- **macOS (Apple Silicon MicroVM):** Follow [`gateway/macos-vm/README.md`](gateway/macos-vm/README.md).
- **Linux / Docker / Podman / Remote gateway:** Follow [`gateway/remote-or-linux/README.md`](gateway/remote-or-linux/README.md).

The base image is built by CI in [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog) on every push to `main` that changes `images/base/**` and published to `ghcr.io/bbrowning/openshell-dev-base` (linux/arm64 and linux/amd64) — nothing to build locally:

- `latest` tracks `main`. For a reproducible pin, use an immutable `sha-<short>` tag or the image digest — see the [`images/base/README.md`](https://github.com/bbrowning/openshell-sandbox-catalog/blob/main/images/base/README.md) in the catalog repo.
- To customize the OS layer or build your own, see the same page, then set `default_image` in `~/.config/openshell/gateway.toml` — or point your catalog template at your own image.
- **Note (macOS `vm` driver):** `--from` accepts an image reference or a rootfs tar — never a `Dockerfile`. Pulling from ghcr.io works with no Docker installed.

### 2. Install the catalog and create a managed sandbox

1. Install the reviewed catalog (the gateway guides get the gateway up; `ods` renders the sandbox lifecycle from it):

   ```text
   ods catalog install https://github.com/bbrowning/openshell-sandbox-catalog.git --git-ref v1.0.0 --alias daily
   ods catalog list
   ```

   The install records the exact commit and a catalog digest; every sandbox created from it pins that digest.

2. Host configuration lives in `~/.config/ods/config.yaml` (`llm_host`; the `vm` section — `vm.state_dir` and `vm.image_account` — is optional and only needed for the Apple Silicon `vm` driver).

3. Create, then verify:

   ```text
   ods sandbox create --catalog daily --template tier1 --name foo
   ods sandbox verify --name foo
   ```

   (`tier1` is the template shipped by the catalog today; the catalog owns template names.)

   Image, policy, guest files, and providers are fixed at creation time and digest-pinned in host state.

4. Connect over `ssh` with `tmux -CC`. Run `ods sandbox ssh-config --name foo --write` once to install the managed fragment, then reference it from your SSH setup as described in [`docs/ods.md`](docs/ods.md).

5. GitHub auth is a later step, not a blocker: public repos clone over plain https with no credential. Attach a fork-scoped PAT when you want private repos or authenticated `gh`.

### 3. Backups, restore, and retirement

`ods sandbox backup` creates a target-independent backup of any exact source (managed or foreign). Restore is plan-hash-gated: `ods sandbox preflight` reviews a backup against the exact managed target and prints the plan hash; `ods sandbox restore --backup <backup-id> --target-name <name> --plan-hash <hash>` executes it. `ods sandbox delete --name <name> --instance <exact-instance-id>` retires a managed sandbox. `ods sandbox stop --name <name>` and `ods sandbox start --name <name>` reboot a managed sandbox (exact-instance revalidated, no state change). See [`docs/ods.md`](docs/ods.md) for the full contracts.

## Further Reading

- [`docs/ods.md`](docs/ods.md) — `ods` model, safety invariants, catalog registry, backup/restore/delete contracts, and Mac runtime validation.
- [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog) — the sandbox catalog: base image, policies, guest files, provider profiles.
