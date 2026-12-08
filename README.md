# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver (`libkrun` / `Hypervisor.framework`) with **zero host directory bind mounts**, while keeping everything here (`images/`, `policies/`, `providers/`, `guest/`, `docs/`) portable to any OpenShell gateway (Linux, Docker, Podman, or remote Kubernetes). The docs use bare `openshell` CLI commands everywhere -- no wrapper scripts to maintain or audit.

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS (eliminating endpoint security / CrowdStrike Falcon scan overhead on `git`, `npm`, `cargo`, and agent greps) and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys (self-hosted LLM endpoints, GitHub PATs) are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** Slow-moving OS packages and C headers live in `images/base/Dockerfile` (`/usr` read-only under Landlock). Fast-moving language runtimes and coding harnesses live in writable `/home/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Two-tier trust model:**
  - **Tier 1 (`tier1-*`):** Trusted daily dev environments with broader dev egress and repo-scoped GitHub push access.
  - **Tier 2 (`tier2-*`):** Restricted sandboxes for untrusted repos or autonomous agent runs -- default-deny egress, read-only GitHub access, and git-over-SSH commit harvesting into Tier 1.
- **Native terminal workflow:** Connects via `openshell sandbox ssh-config` + `tmux -CC` in iTerm2, with automatic profile switching driven by sandbox hostnames.

## Repository Layout

```text
openshell-dev-setup/
|-- images/base/                 # Multi-arch Ubuntu 26.04 base Dockerfile (OS tools + C headers + mise)
|-- policies/                    # Creation-time filesystem policies & network_policies snippets
|-- providers/                   # Credential-injection profile templates (no secrets committed)
|-- guest/                       # Userland config uploaded into /home/sandbox (mise + dotfiles)
|-- gateway/
|   |-- macos-vm/                # Apple Silicon MicroVM gateway.toml.example & setup guide
|   `-- remote-or-linux/         # Using this repo against a remote/Linux/K8s gateway
`-- docs/                        # Daily lifecycle, iTerm2 profile switching, and known gotchas
```

## Quickstart

### 1. Configure your gateway

- **macOS (Apple Silicon MicroVM):** Follow [`gateway/macos-vm/README.md`](gateway/macos-vm/README.md).
- **Linux / Docker / Podman / Remote gateway:** Follow [`gateway/remote-or-linux/README.md`](gateway/remote-or-linux/README.md).

### 2. Build (or mirror) the base image

See [`images/base/README.md`](images/base/README.md) for building `images/base/Dockerfile` for `arm64` (macOS MicroVM) or multi-arch (`arm64`/`amd64`).

> **Note (macOS `vm` driver):** `openshell sandbox create --from` takes an image reference or a rootfs tar -- not a `Dockerfile`. Build the image, push it to a registry, and reference it in step 3 (or set `default_image` in `~/.config/openshell/gateway.toml`).

### 3. Create your first sandbox

```zsh
# Create a detached sandbox with upfront writable /home/sandbox and /sandbox
openshell sandbox create --name tier2-work --detach --policy policies/base.yaml

# Or from a registry image:
openshell sandbox create --name tier2-work --detach --policy policies/base.yaml \
  --from <your-registry>/openshell-dev-base:latest
```

### 4. Connect with SSH + `tmux -CC`

OpenShell gives every sandbox its own host key and verifies it against the gateway fingerprint on **every** connection, so a recreated sandbox under the same name is checked against its new key automatically.

```zsh
# One-time: append the sandbox's SSH config block to ~/.ssh/config
# (Host alias is openshell-<name>.<workspace>; workspace defaults to "default")
openshell sandbox ssh-config tier2-work >> ~/.ssh/config

# Connect (iTerm2 tmux -CC integration)
ssh openshell-tier2-work.default -t 'tmux -CC new -A -s dev'
```

Prefer to let OpenShell manage SSH config for you? `openshell sandbox create --editor vscode ...` (or `openshell sandbox connect <name> --editor <editor>`) installs an OpenShell-managed include file at `~/.config/openshell/ssh_config` and an `Include` line in `~/.ssh/config` instead. For a plain non-iTerm2 terminal, use `ssh openshell-tier2-work.default -t 'tmux new -A -s dev'` or `openshell sandbox connect tier2-work`.

### 5. Install userland tools inside the sandbox

Upload `guest/` into the sandbox. This works even with default-deny egress, because uploads go through the OpenShell supervisor, not the network policy:

```zsh
# Create the target directories first
openshell sandbox exec -n tier2-work -- mkdir -p /home/sandbox/.config/mise /home/sandbox/.local/bin

# mise config and dotfiles
openshell sandbox upload tier2-work ./guest/mise/config.toml /home/sandbox/.config/mise/config.toml
openshell sandbox upload tier2-work ./guest/dotfiles/.zshrc    /home/sandbox/.zshrc
openshell sandbox upload tier2-work ./guest/dotfiles/.tmux.conf /home/sandbox/.tmux.conf
```

Notes:

- `openshell sandbox upload` replaces existing destination files; re-run it after pulling changes to this repo.
- `.gitconfig.example` holds placeholders only -- copy it to `.gitconfig`, fill in your identity, and upload that (or create it inside the sandbox): `openshell sandbox upload tier2-work ./.gitconfig /home/sandbox/.gitconfig`.
- Once you attach your LLM/GitHub providers and open registry egress for `mise`, run `mise install` inside the sandbox.

## Further Reading

- [`docs/lifecycle.md`](docs/lifecycle.md) -- Daily `stop`/`start`, `sync` before stop, userland updates, VM-to-VM base-image migration, and git bundle commit harvest.
- [`docs/iterm2.md`](docs/iterm2.md) -- iTerm2 Automatic Profile Switching by sandbox tier.
- [`docs/gotchas.md`](docs/gotchas.md) -- Immutable Landlock paths, `HOME` resolution, VM sizing, network rule `binaries` path matching, and `OPENAI_BASE_URL` binding.
