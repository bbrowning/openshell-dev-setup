# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver, while keeping everything here portable to any OpenShell gateway.

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** Slow-moving OS packages and C headers live in `images/base/Dockerfile`. Fast-moving language runtimes and coding harnesses live in writable `/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Two-tier trust model:**
  - **Tier 1 (`tier1-*`):** Trusted daily dev environments with broader dev egress and repo-scoped GitHub push access. This keeps dev dependencies and coding assistants off the actual host and into a controlled sandbox, albeit with broader access than Tier 2 below.
  - **Tier 2 (`tier2-*`):** Restricted sandboxes for untrusted repos or autonomous agent runs -- default-deny egress, read-only GitHub access, and git-over-SSH commit harvesting into Tier 1.
- **Native terminal workflow:** Connects via `openshell sandbox ssh-config` + `tmux -CC` in iTerm2, with automatic profile switching driven by sandbox hostnames.

## Repository Layout

```text
openshell-dev-setup/
|-- images/base/                 # Multi-arch Fedora base Dockerfile
|-- policies/                    # Creation-time filesystem policies & network_policies snippets
|-- providers/                   # Credential-injection profile templates
|-- guest/                       # Userland config uploaded into /sandbox
|-- gateway/
|   |-- macos-vm/                # Apple Silicon MicroVM gateway.toml.example & setup guide
|   `-- remote-or-linux/         # Using this repo against a remote/Linux/K8s gateway
`-- docs/                        # Daily lifecycle, iTerm2 profile switching, and known gotchas
```

## Quickstart

### 1. Configure your gateway

- **macOS (Apple Silicon MicroVM):** Follow [`gateway/macos-vm/README.md`](gateway/macos-vm/README.md).
- **Linux / Docker / Podman / Remote gateway:** Follow [`gateway/remote-or-linux/README.md`](gateway/remote-or-linux/README.md).

### 2. Create your first sandbox

The base image is built by CI on every push to `main` and published to `ghcr.io/bbrowning/openshell-dev-base` (linux/arm64 and linux/amd64) -- nothing to build locally:

```zsh
# Create a detached sandbox with an upfront-writable /sandbox workspace
openshell sandbox create --name tier2-work --detach --policy policies/base.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest
```

- `latest` tracks `main`. For a reproducible pin, use an immutable `sha-<short>` tag or the image digest -- see [`images/base/README.md`](images/base/README.md).
- To customize the OS layer or build your own (Apple `container`, multi-arch Buildx, or a local Docker/Podman store), see [`images/base/README.md`](images/base/README.md), then set `default_image` in `~/.config/openshell/gateway.toml` -- or pass `--from <your-image>` instead.
- **Note (macOS `vm` driver):** `--from` accepts an image reference or a rootfs tar -- never a `Dockerfile`. Pulling from ghcr.io works with no Docker installed. Only building your own image requires registry access, because Apple `container`'s local image store is not visible to the driver.

### 3. Connect with SSH + `tmux -CC`

OpenShell gives every sandbox its own host key and verifies it against the gateway fingerprint on **every** connection, so a recreated sandbox under the same name is checked against its new key automatically.

```zsh
# One-time: append the sandbox's SSH config block to ~/.ssh/config
# (Host alias is openshell-<name>.<workspace>; workspace defaults to "default")
openshell sandbox ssh-config tier2-work >> ~/.ssh/config

# Connect (iTerm2 tmux -CC integration)
ssh openshell-tier2-work.default -t 'tmux -CC new -A -s dev'
```

Prefer to let OpenShell manage SSH config for you? `openshell sandbox create --editor vscode ...` (or `openshell sandbox connect <name> --editor <editor>`) installs an OpenShell-managed include file at `~/.config/openshell/ssh_config` and an `Include` line in `~/.ssh/config` instead. For a plain non-iTerm2 terminal, use `ssh openshell-tier2-work.default -t 'tmux new -A -s dev'` or `openshell sandbox connect tier2-work`.

### 4. Install userland tools inside the sandbox

Upload `guest/` into the sandbox. This works even with default-deny egress, because uploads go through the OpenShell supervisor, not the network policy:

```zsh
# Create the target directories first
openshell sandbox exec -n tier2-work -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin

# mise config and dotfiles
openshell sandbox upload tier2-work ./guest/mise/config.toml /sandbox/.config/mise/config.toml
openshell sandbox upload tier2-work ./guest/dotfiles/.zshrc    /sandbox/.zshrc
openshell sandbox upload tier2-work ./guest/dotfiles/.tmux.conf /sandbox/.tmux.conf
```

Notes:

- `openshell sandbox upload` replaces existing destination files; re-run it after pulling changes to this repo.
- `.gitconfig.example` holds placeholders only -- copy it to `.gitconfig`, fill in your identity, and upload that (or create it inside the sandbox): `openshell sandbox upload tier2-work ./.gitconfig /sandbox/.gitconfig`.
- Once you attach your LLM/GitHub providers and open registry egress for `mise`, run `mise install` inside the sandbox.

## Further Reading

- [`docs/lifecycle.md`](docs/lifecycle.md) -- Daily `stop`/`start`, `sync` before stop, userland updates, VM-to-VM base-image migration, and git bundle commit harvest.
- [`docs/iterm2.md`](docs/iterm2.md) -- iTerm2 Automatic Profile Switching by sandbox tier.
- [`docs/gotchas.md`](docs/gotchas.md) -- Immutable Landlock paths, `HOME` resolution, VM sizing, network rule `binaries` path matching, and `OPENAI_BASE_URL` binding.
