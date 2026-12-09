# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver, while keeping everything here portable to any OpenShell gateway.

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** Slow-moving OS packages and C headers live in `images/base/Dockerfile`. Fast-moving language runtimes and coding harnesses live in writable `/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Two-tier trust model** (host Mac is Tier 0 -- browser, Slack, signing, master keys):
  - **Tier 1 (`tier1-daily`, one long-lived sandbox):** Trusted interactive work across many repos. Broad public-dev-surface HTTPS egress on port 443 (recursive host wildcards -- universal `**` is rejected by the policy linter), coding assistants in auto-approve mode, fork-scoped GitHub push via provider, self-hosted LLM via provider. Good for upstream dev, tests, and lower-risk agent runs. Keeps assistants off the host without slowing you down -- but anything that runs here can reach the internet, so no cloud/prod credentials, ever.
  - **Tier 2 (`tier2-<slug>`, N ephemeral sandboxes):** Blast chambers for `--yolo` runs and untrusted code. Default-deny egress; the only reachable endpoints are the ones your attached providers grant (self-hosted LLM; a read-only public-repo GitHub PAT so `gh` works). Harvest results with `git bundle`, then delete the sandbox.
- **Native terminal workflow:** Connects via `openshell sandbox ssh-config` + `tmux -CC` in iTerm2, with automatic profile switching driven by sandbox hostnames.
- **Explicit `openshell` commands, no wrappers:** This repo ships policies, profiles, and runbooks -- not scripts. Every step is a plain `openshell` invocation so you internalize the tool; `docs/tier1.md` and `docs/tier2.md` spell out the full command sequences.

## Repository Layout

```text
openshell-dev-setup/
|-- images/base/                 # Multi-arch Fedora base Dockerfile
|-- policies/
|   |-- base.yaml                # Minimal creation-time policy (default-deny)
|   |-- tier1-daily.yaml         # Tier 1: broad dev-surface HTTPS egress, PTYs enabled
|   |-- tier2-yolo.yaml          # Tier 2: default-deny, PTYs enabled
|   `-- network-snippets/        # Fragments to merge into a live policy
|-- providers/                   # Credential-injection profile templates & PAT recipes
|-- guest/                       # Userland config uploaded into /sandbox
|-- gateway/
|   |-- macos-vm/                # Apple Silicon MicroVM gateway.toml.example & setup guide
|   `-- remote-or-linux/         # Using this repo against a remote/Linux/K8s gateway
`-- docs/                        # tier1/tier2 runbooks, lifecycle, iTerm2 switching, gotchas
```

## Quickstart

### 1. Configure your gateway

- **macOS (Apple Silicon MicroVM):** Follow [`gateway/macos-vm/README.md`](gateway/macos-vm/README.md).
- **Linux / Docker / Podman / Remote gateway:** Follow [`gateway/remote-or-linux/README.md`](gateway/remote-or-linux/README.md).

The base image is built by CI on every push to `main` and published to `ghcr.io/bbrowning/openshell-dev-base` (linux/arm64 and linux/amd64) -- nothing to build locally:

- `latest` tracks `main`. For a reproducible pin, use an immutable `sha-<short>` tag or the image digest -- see [`images/base/README.md`](images/base/README.md).
- To customize the OS layer or build your own, see [`images/base/README.md`](images/base/README.md), then set `default_image` in `~/.config/openshell/gateway.toml` -- or pass `--from <your-image>` instead.
- **Note (macOS `vm` driver):** `--from` accepts an image reference or a rootfs tar -- never a `Dockerfile`. Pulling from ghcr.io works with no Docker installed.

### 2. Tier 1: bring up the daily driver

Full runbook with per-step verification: [`docs/tier1.md`](docs/tier1.md). The short version (explicit commands, no wrappers):

```zsh
# Create the sandbox with broad-HTTPS egress baked in at creation time
openshell sandbox create --name tier1-daily --detach \
  --policy policies/tier1-daily.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest

# One-time: append the sandbox's SSH config block (Host alias openshell-tier1-daily.default)
openshell sandbox ssh-config tier1-daily >> ~/.ssh/config

# Upload userland config (uploads go through the supervisor, not the network policy)
openshell sandbox exec -n tier1-daily -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin
openshell sandbox upload tier1-daily ./guest/mise/config.toml /sandbox/.config/mise/
openshell sandbox upload tier1-daily ./guest/dotfiles/.zshrc    /sandbox/
openshell sandbox upload tier1-daily ./guest/dotfiles/.tmux.conf /sandbox/

# Install the pinned toolchain (registries already allowlisted -- no registry merge needed)
openshell sandbox exec -n tier1-daily -- /usr/local/bin/mise install

# Attach providers: fork-scoped GitHub PAT + your self-hosted LLM endpoint
# (profile import, provider create, attach --wait) -- see docs/tier1.md and providers/README.md

# Connect (iTerm2 tmux -CC integration)
ssh openshell-tier1-daily.default -t 'tmux -CC new -A -s dev'
```

Tier 1 push access is repo-scoped: merge `policies/network-snippets/github-push.yaml.example` for each repo you want to push to -- clone/fetch/REST work without it.

### 3. Tier 2: spin up a blast chamber

Full runbook (including the read-only public-repo PAT and the self-hosted-LLM provider for harness X / model Y): [`docs/tier2.md`](docs/tier2.md). The short version:

```zsh
# Create an ephemeral, default-deny sandbox for one risky task
openshell sandbox create --name tier2-<slug> --detach \
  --policy policies/tier2-yolo.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest

openshell sandbox ssh-config tier2-<slug> >> ~/.ssh/config
openshell sandbox exec -n tier2-<slug> -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin
openshell sandbox upload tier2-<slug> ./guest/mise/config.toml /sandbox/.config/mise/
# ... attach LLM provider (+ read-only public-repo GitHub provider), then:

ssh openshell-tier2-<slug>.default -t 'tmux -CC new -A -s dev'
# inside: claude --dangerously-skip-permissions
```

Package registries are default-deny on Tier 2; installing the mise toolchain needs a temporary registry-policy merge (documented in [`docs/tier2.md`](docs/tier2.md)). When the work is done, harvest it with a `git bundle` over SSH into Tier 1 ([`docs/lifecycle.md`](docs/lifecycle.md)) and delete the sandbox.

## Further Reading

- [`docs/tier1.md`](docs/tier1.md) -- Tier 1 daily-driver runbook: providers, fork-scoped push, repos layout, lifecycle.
- [`docs/tier2.md`](docs/tier2.md) -- Tier 2 blast-chamber runbook: spin-up, read-only `gh` PAT, self-hosted LLM profiles, harvest & delete.
- [`docs/lifecycle.md`](docs/lifecycle.md) -- Daily `stop`/`start`, `sync` before stop, userland updates, VM-to-VM base-image migration, and git bundle commit harvest.
- [`docs/iterm2.md`](docs/iterm2.md) -- iTerm2 Automatic Profile Switching by sandbox tier.
- [`docs/gotchas.md`](docs/gotchas.md) -- Immutable Landlock paths, `HOME` resolution, VM sizing, network rule `binaries` path matching, and `OPENAI_BASE_URL` binding.
