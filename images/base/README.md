# Base Sandbox Image

This image provides a minimal, slow-moving OS layer on Fedora 45 (`registry.fedoraproject.org/fedora:45`, digest-pinned) with:

- Terminal and shell essentials (`tmux`, `zsh`, `git`, `ripgrep`, `jq`), all from the stock Fedora `Everything` repo -- no third-party repos are required.
- C toolchain and common development headers (`gcc`, `gcc-c++`, `make`, `pkg-config`, `openssl-devel`, `libffi-devel`, `zlib-devel`, `sqlite-devel`) so userland toolchains never stall against a read-only `/usr`.
- `mise` at `/usr/local/bin/mise` (pinned via `MISE_VERSION`, checksum-verified by the installer). Its data, cache, and shims live in writable `/sandbox/.local/share/mise` by default; `/etc/profile.d/mise.sh` (bash) and `/etc/zshrc` (zsh, the Fedora global path) activate shims for login shells. On the `vm` driver, Dockerfile `ENV` values never reach the workload, so login-shell activation (or Docker/Podman `ENV`) is how mise gets on `PATH`.

Fedora is Red Hat's community distribution: freely redistributable, pullable anonymously (no subscription, no NVIDIA auth), and published as an OCI index covering `linux/arm64`, `linux/amd64`, `linux/s390x`, and `linux/ppc64le`. The pinned digest in `FROM` is that index. Fedora ships a new release roughly twice a year with ~13 months of support -- re-pin the index digest when bumping to the next release.

Everything fast-moving (Node, Python, Go, Rust, `uv`, `gh`, coding harnesses) is installed in writable `/sandbox` via `guest/mise/config.toml` so it can be upgraded in place without rebuilding this image. Deliberately excluded from the first-pass image (add back as needed): `git-lfs`, `cmake`/`ninja`, `rsync`, `fd`, `bat`, `fzf`, editors beyond the stock `vi` (the Fedora base layer already ships vim-minimal, so `git commit` works out of the box), `strace`/`lsof`, `gnupg`, `locales` (`C.UTF-8` is available) -- all of these are in the stock Fedora repo if wanted. Note the cost: adding any of them back is an image rebuild plus a sandbox recreate (filesystem rules are immutable after creation, `docs/gotchas.md` #1), not an in-guest package install.

## Prebuilt image (most users: skip ahead)

CI builds this `Dockerfile` on every push to `main` that changes `images/base/**` and publishes it to ghcr.io:

```text
ghcr.io/bbrowning/openshell-dev-base:latest    # tracks main
ghcr.io/bbrowning/openshell-dev-base:sha-<short>  # immutable per-commit build
```

Both tags are multi-arch (`linux/arm64`, `linux/amd64`). Use `--from ghcr.io/bbrowning/openshell-dev-base:latest` -- no local build needed.

> **Fork note:** the ghcr package is created **private** by default on its first CI push, and anonymous pulls then fail with `manifest unknown` / 401. Flip it public once (Package → Package settings → Change visibility) before sharing `--from` references.

To pin an exact artifact instead of the moving `latest` tag, use the digest: `docker buildx imagetools inspect ghcr.io/bbrowning/openshell-dev-base:latest` and reference `ghcr.io/bbrowning/openshell-dev-base@sha256:...`.

Build this yourself only to customize the OS layer or to avoid ghcr.io. The rest of this file covers building.

## Building

This `Dockerfile` contains no architecture-specific URLs, and the pinned Fedora 45 index covers all target platforms, so the same source builds for both `linux/arm64` (Apple Silicon MicroVMs) and `linux/amd64` (Linux/remote gateways). Re-check the digest pin in `FROM` when bumping the Fedora release.

`openshell sandbox create --from` accepts a **container image reference or a rootfs tar** -- never a `Dockerfile`. And on the macOS `vm` driver, images are resolved from a local Docker/Podman store (via the Docker-compatible API) or pulled from a registry; Apple `container`'s image store is **not** consulted by the driver. The prebuilt ghcr.io image avoids this entirely (it is already in a public registry); if you build your own, the path is: build -> push to a registry -> reference the image.

### Option A: Build with Apple `container` (macOS, no Docker Desktop)

```zsh
container build --platform linux/arm64 -t <your-registry>/openshell-dev-base:latest ./images/base
container image push <your-registry>/openshell-dev-base:latest
```

Then create sandboxes with `--from <your-registry>/openshell-dev-base:latest` (or set `default_image` in `~/.config/openshell/gateway.toml`).

### Option B: Multi-arch build with Docker Buildx / Podman

```sh
docker buildx build \
  --platform linux/arm64,linux/amd64 \
  -t <your-registry>/openshell-dev-base:latest \
  --push \
  ./images/base
```

Or build/tag locally and let a local Docker/Podman store serve the image to the `vm` driver (no registry required):

```sh
docker build -t openshell-dev-base:latest ./images/base   # visible to the vm driver via the local Docker store
openshell sandbox create --name tier2-work --detach \
  --from openshell-dev-base:latest \
  --policy ./policies/base.yaml
```
