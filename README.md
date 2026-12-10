# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver, while keeping everything here portable to any OpenShell gateway.

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** Slow-moving OS packages and C headers live in `images/base/Dockerfile`. Fast-moving language runtimes and coding harnesses live in writable `/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Two-tier trust model** (host Mac is Tier 0 -- browser, Slack, signing, master keys):
  - **Tier 1 (`tier1-daily`, one long-lived sandbox):** Trusted interactive work across many repos. Broad public-dev-surface HTTPS egress on port 443 (recursive host wildcards -- universal `**` is rejected by the policy linter), coding assistants in auto-approve mode, self-hosted LLM via provider, public GitHub clone/fetch with no credential (attach the fork-scoped PAT for private repos and authenticated `gh`; push is an opt-in you add later). Good for upstream dev, tests, and lower-risk agent runs. Keeps assistants off the host without slowing you down -- but anything that runs here can reach the internet, so no cloud/prod credentials, ever.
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

Full runbook: [`docs/tier1.md`](docs/tier1.md). About 15 minutes, first agent run included. The shape of it:

1. Gateway up (one of the gateway guides above), then create the sandbox -- broad-HTTPS egress is baked in at creation time, and image + policy are fixed at this moment.
2. Append the sandbox's SSH config block once, upload the userland config (`guest/`: mise manifest, bashrc, bash_profile, tmux.conf), and run `mise install` -- registries are already on the allowlist, so no policy change is needed.
3. Attach your self-hosted LLM provider (profile import, create, attach --wait) and connect over `ssh` with `tmux -CC` -- point a harness at the profile host, run it, and that first agent session is the install check.
4. GitHub auth is a later step, not a blocker: public repos clone over plain https with no credential. Attach the fork-scoped PAT when you want private repos or authenticated `gh`; push is a repo-scoped opt-in after that (merge `policies/network-snippets/github-push.yaml.example` per fork -- see `providers/README.md` section 2).

### 3. Tier 2: spin up a blast chamber

Full runbook (including the read-only public-repo PAT and the self-hosted-LLM provider for harness X / model Y): [`docs/tier2.md`](docs/tier2.md). The shape of it:

1. Create an ephemeral, default-deny sandbox named `tier2-<slug>`.
2. Append its SSH config block, upload the userland config, then temporarily merge the registry fragment in `policies/network-snippets/` so `mise install` can fetch -- restore default-deny when the install finishes.
3. Attach providers: your self-hosted LLM endpoint (required) plus a read-only public-repo GitHub PAT (optional but handy) -- token recipes in [`providers/README.md`](providers/README.md).
4. Seed the repo in with a `git bundle` over SSH (no mounts), run your `--yolo` agent inside `tmux -CC`.
5. Harvest the work with a `git bundle` back into Tier 1, then `stop` and `delete` the sandbox ([`docs/lifecycle.md`](docs/lifecycle.md)).

## Further Reading

- [`docs/tier1.md`](docs/tier1.md) -- Tier 1 daily-driver runbook: providers, repos layout, lifecycle. Push is an opt-in addendum.
- [`docs/tier2.md`](docs/tier2.md) -- Tier 2 blast-chamber runbook: spin-up, read-only `gh` PAT, self-hosted LLM profiles, harvest & delete.
- [`docs/lifecycle.md`](docs/lifecycle.md) -- Daily `stop`/`start`, `sync` before stop, userland updates, VM-to-VM base-image migration, and git bundle commit harvest.
- [`docs/iterm2.md`](docs/iterm2.md) -- iTerm2 Automatic Profile Switching by sandbox tier.
- [`docs/gotchas.md`](docs/gotchas.md) -- Immutable Landlock paths, `HOME` resolution, VM sizing, network rule `binaries` path matching, and `OPENAI_BASE_URL` binding.
