# openshell-dev-setup

Version-controlled, gateway-agnostic setup for long-lived, stateful agentic development environments on [OpenShell](https://docs.nvidia.com/openshell/).

Designed for Apple Silicon macOS workstations running OpenShell's `vm` driver, while keeping everything here portable to any OpenShell gateway.

## Design Principles

- **Zero host bind mounts:** Keeps guest file I/O off macOS APFS and preserves strict host isolation.
- **No real secrets inside sandboxes:** API keys are injected at the OpenShell supervisor proxy layer; the guest only sees placeholders.
- **Immutable OS baseline + mutable userland:** Slow-moving OS packages and C headers live in [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog) (`images/base/Dockerfile`, built by CI there). Fast-moving language runtimes and coding harnesses live in writable `/sandbox` via `mise` so you can patch them in place with `mise upgrade`.
- **Two-tier trust model** (host Mac is Tier 0 -- browser, Slack, signing, master keys):
  - **Tier 1 (N named long-lived sandboxes):** Trusted interactive work across many repos. Broad public-dev-surface HTTPS egress on port 443 (recursive host wildcards -- universal `**` is rejected by the policy linter), coding assistants in auto-approve mode, self-hosted LLM via provider, public GitHub clone/fetch with no credential (attach the fork-scoped PAT for private repos and authenticated `gh`; push is an opt-in you add later). Good for upstream dev, tests, and lower-risk agent runs. Keeps assistants off the host without slowing you down -- but anything that runs here can reach the internet, so no cloud/prod credentials, ever.
  - **Tier 2 (`tier2-<slug>`, N ephemeral sandboxes):** Blast chambers for `--yolo` runs and untrusted code. Default-deny egress; the only reachable endpoints are the ones your attached providers grant (self-hosted LLM; a read-only public-repo GitHub PAT so `gh` works). Harvest results with `git bundle`, then delete the sandbox. **(Draft -- never executed end-to-end; see [`docs/tier2.md`](docs/tier2.md).)**
- **Native terminal workflow:** Connects via `openshell sandbox ssh-config` + `tmux -CC` in iTerm2, with automatic profile switching driven by sandbox hostnames.
- **Explicit `openshell` commands, narrow operator UX:** The runbooks remain the audit trail, and every lifecycle step remains a plain `openshell` invocation. `ods` only automates those exact reviewed sequences under the fixed allowlist defined in [`docs/ods.md`](docs/ods.md); it never becomes a generic `openshell` proxy, accepts host paths, or mutates foreign sandboxes.

## Repository Layout

```text
openshell-dev-setup/
|-- Cargo.toml                 # `ods` Rust CLI
|-- Cargo.lock
|-- ods.lock.yaml              # Reviewed, digest-pinned desired state for `ods`
|-- src/                       # `ods` implementation
|-- tests/
|-- policies/
|   |-- base.yaml                # Minimal creation-time policy (default-deny)
|   |-- tier1.yaml               # Tier 1: broad dev-surface HTTPS egress, PTYs enabled
|   |-- tier2-yolo.yaml          # Tier 2 (DRAFT): default-deny, PTYs enabled
|   `-- network-snippets/        # Fragments to merge into a live policy
|-- providers/                   # Credential-injection profile templates & PAT recipes
|-- guest/                       # Userland config uploaded into /sandbox
|-- gateway/
|   |-- macos-vm/                # Apple Silicon MicroVM gateway.toml.example & setup guide
|   `-- remote-or-linux/         # Using this repo against a remote/Linux/K8s gateway
`-- docs/                        # ods design, tier1/tier2 runbooks, lifecycle, iTerm2 switching, gotchas
```

## Quickstart

### 1. Configure your gateway

- **macOS (Apple Silicon MicroVM):** Follow [`gateway/macos-vm/README.md`](gateway/macos-vm/README.md).
- **Linux / Docker / Podman / Remote gateway:** Follow [`gateway/remote-or-linux/README.md`](gateway/remote-or-linux/README.md).

The base image is built by CI in [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog) on every push to `main` that changes `images/base/**` and published to `ghcr.io/bbrowning/openshell-dev-base` (linux/arm64 and linux/amd64) -- nothing to build locally:

- `latest` tracks `main`. For a reproducible pin, use an immutable `sha-<short>` tag or the image digest -- see the [`images/base/README.md`](https://github.com/bbrowning/openshell-sandbox-catalog/blob/main/images/base/README.md) in the catalog repo.
- To customize the OS layer or build your own, see the same page, then set `default_image` in `~/.config/openshell/gateway.toml` -- or pass `--from <your-image>` instead.
- **Note (forking this repo):** the ghcr package is created **private** on the first CI push; flip it public once (Package → Package settings → Change visibility) or coworkers get `manifest unknown` / 401 from `sandbox create --from`.
- **Note (macOS `vm` driver):** `--from` accepts an image reference or a rootfs tar -- never a `Dockerfile`. Pulling from ghcr.io works with no Docker installed.

### 2. Tier 1: bring up a named managed sandbox

Target runbook: [`docs/tier1-migration.md`](docs/tier1-migration.md). Named lifecycle, source-only backup, and restore are implemented; the migration workflow is runnable up to final managed exact-ID deletion. The shape of it:

1. Gateway up (one of the gateway guides above), then create the sandbox -- broad-HTTPS egress is baked in at creation time, and image + policy are fixed at this moment.
2. Append the sandbox's SSH config block once, upload the userland config (`guest/`: mise manifest, bashrc, bash_profile, tmux.conf) plus the generated `.gitconfig`, and run `mise install` -- registries are already on the allowlist, so no policy change is needed.
3. Attach your self-hosted LLM provider (profile import, create, attach --wait) and connect over `ssh` with `tmux -CC` -- point a harness at the profile host, run it, and that first agent session is the install check.
4. GitHub auth is a later step, not a blocker: public repos clone over plain https with no credential. Attach the fork-scoped PAT when you want private repos or authenticated `gh`; push is an opt-in after that: merge `policies/network-snippets/github-push-account.yaml.example` once per sandbox lifetime, then check each fork into the PAT's repository list (see `providers/README.md` section 2).

### 3. Tier 2 (draft): blast chambers for untrusted work

Full runbook: [`docs/tier2.md`](docs/tier2.md). **Status: draft -- designed, never executed end-to-end. Do not follow it yet.** Until it is tested, keep untrusted repos, sketchy dependencies, and `--yolo` agent runs off the sandboxes entirely: `tier1` has internet egress, so they do not belong there either.

## Further Reading

- [`docs/tier1.md`](docs/tier1.md) -- Legacy manual Tier 1 reference: providers, repos layout, guest files. Push is an opt-in addendum.
- [`docs/tier1-migration.md`](docs/tier1-migration.md) -- Target foreign-to-managed and replacement migration workflow.
- [`docs/ods.md`](docs/ods.md) -- Named multi-sandbox `ods` model, safety invariants, backup/restore contracts, and implementation milestones.
- [`docs/tier2.md`](docs/tier2.md) -- Tier 2 blast-chamber runbook: spin-up, read-only `gh` PAT, self-hosted LLM profiles, harvest & delete. **Draft -- untested.**
- [`docs/lifecycle.md`](docs/lifecycle.md) -- Daily `stop`/`start`, `sync` before stop, userland updates, and sandbox replacement.
- [`docs/iterm2.md`](docs/iterm2.md) -- iTerm2 Automatic Profile Switching by sandbox tier.
- [`docs/gotchas.md`](docs/gotchas.md) -- Immutable Landlock paths, `HOME` resolution, VM sizing, network rule `binaries` path matching, and `OPENAI_BASE_URL` binding.
