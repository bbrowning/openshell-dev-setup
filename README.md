# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver (`libkrun` / `Hypervisor.framework`) with **zero host directory bind mounts**, while keeping all sandbox definitions (`images/`, `policies/`, `providers/`, `guest/`, `scripts/`) portable to any OpenShell gateway (Linux, Docker, Podman, or remote Kubernetes).

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS (eliminating endpoint security / CrowdStrike Falcon scan overhead on `git`, `npm`, `cargo`, and agent greps) and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys (self-hosted LLM endpoints, GitHub PATs) are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** Slow-moving OS packages and C headers live in `images/base/Dockerfile` (`/usr` read-only under Landlock). Fast-moving language runtimes and coding harnesses live in writable `/home/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Two-tier trust model:**
  - **Tier 1 (`tier1-*`):** Trusted daily dev environments with broader dev egress and repo-scoped GitHub push access.
  - **Tier 2 (`tier2-*`):** Restricted sandboxes for untrusted repos or autonomous agent runs—default-deny egress, read-only GitHub access, and git-over-SSH commit harvesting into Tier 1.
- **Native terminal workflow:** Connects via `openshell sandbox ssh-config` + `tmux -CC` in iTerm2, with automatic profile switching driven by sandbox hostnames.

## Repository Layout

```text
openshell-dev-setup/
├── justfile                     # Optional task runner wrapping scripts/
├── images/base/                 # Multi-arch Ubuntu 26.04 base Dockerfile (OS tools + C headers + mise)
├── policies/                    # Creation-time filesystem policies & hot-reloadable network snippets
├── providers/                   # Credential-injection profile templates (no secrets committed)
├── guest/                       # Userland config applied inside /home/sandbox (mise + dotfiles)
├── gateway/
│   ├── macos-vm/                # Apple Silicon MicroVM gateway.toml.example & setup guide
│   └── remote-or-linux/         # Using this repo against a remote/Linux/K8s gateway
├── scripts/                     # Thin client-side helpers (create, ssh, refresh, harvest)
└── docs/                        # Daily lifecycle, iTerm2 profile switching, and known gotchas
```

## Quickstart

### 1. Configure your gateway

- **macOS (Apple Silicon MicroVM):** Follow [`gateway/macos-vm/README.md`](gateway/macos-vm/README.md).
- **Linux / Docker / Podman / Remote gateway:** Follow [`gateway/remote-or-linux/README.md`](gateway/remote-or-linux/README.md).

### 2. Build (or mirror) the base image

See [`images/base/README.md`](images/base/README.md) for building `images/base/Dockerfile` for `arm64` (macOS MicroVM) or multi-arch (`arm64`/`amd64`).

### 3. Create your first sandbox

```zsh
# Create a detached sandbox with upfront writable /home/sandbox and /sandbox
./scripts/create tier2-work --policy policies/base.yaml

# Or with a custom base image:
./scripts/create tier2-work --from <your-registry>/openshell-dev-base:latest --policy policies/base.yaml
```

### 4. Connect with SSH + `tmux -CC`

```zsh
./scripts/ssh tier2-work
```

### 5. Bootstrap userland tools inside the sandbox

Upload `guest/` into the sandbox (works even with default-deny egress):

```zsh
openshell sandbox upload tier2-work ./guest /home/sandbox/.openshell-guest
openshell sandbox exec -n tier2-work -- /home/sandbox/.openshell-guest/bootstrap.sh
```

Once you attach your LLM/GitHub providers and open registry egress for `mise`, run `mise install` inside the sandbox.

## Further Reading

- [`docs/lifecycle.md`](docs/lifecycle.md) — Daily `stop`/`start`, `sync` before stop, userland updates, and zero-host-disk base-image refreshes.
- [`docs/iterm2.md`](docs/iterm2.md) — iTerm2 Automatic Profile Switching by sandbox tier.
- [`docs/gotchas.md`](docs/gotchas.md) — Immutable Landlock paths, `HOME` resolution, VM sizing, and `OPENAI_BASE_URL` binding.
