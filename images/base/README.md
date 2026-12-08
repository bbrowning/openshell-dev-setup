# Base Sandbox Image

This image provides a minimal, slow-moving OS layer on Ubuntu 26.04 (`nvcr.io/nvidia/base/ubuntu:26.04`, digest-pinned) with:

- Terminal and shell essentials (`tmux`, `zsh`, `git`, `ripgrep`, `jq`).
- C toolchain and common development headers (`build-essential`, `pkg-config`, `libssl-dev`, `libffi-dev`, `zlib1g-dev`, `libsqlite3-dev`) so userland toolchains never stall against a read-only `/usr`.
- `mise` at `/usr/local/bin/mise` (pinned via `MISE_VERSION`, checksum-verified by the installer). Its data, cache, and shims live in writable `/sandbox/.local/share/mise` by default; `/etc/profile.d/mise.sh` and `/etc/zsh/zshrc` activate shims for login shells. On the `vm` driver, Dockerfile `ENV` values never reach the workload, so login-shell activation (or Docker/Podman `ENV`) is how mise gets on `PATH`.

Everything fast-moving (Node, Python, Go, Rust, `uv`, `gh`, coding harnesses) is installed in writable `/sandbox` via `guest/mise/config.toml` so it can be upgraded in place without rebuilding this image. Deliberately excluded from the first-pass image (add back as needed): `git-lfs`, `cmake`/`ninja`, `rsync`, `fd`, `bat`, `fzf`, editors, `strace`/`lsof`, `gnupg`, `locales` (Ubuntu 26.04 ships `C.UTF-8`).

## Building

This `Dockerfile` contains no architecture-specific URLs, so the same source should build for both `linux/arm64` (Apple Silicon MicroVMs) and `linux/amd64` (Linux/remote gateways). Note it has **never been built or tested** -- verify your build before relying on it (see the Apple `container` path below), and re-check the digest pin in `FROM` when bumping the Ubuntu tag.

`openshell sandbox create --from` accepts a **container image reference or a rootfs tar** -- never a `Dockerfile`. And on the macOS `vm` driver, images are resolved from a local Docker/Podman store (via the Docker-compatible API) or pulled from a registry; Apple `container`'s image store is **not** consulted by the driver. So on a Docker-less Mac, the path is: build -> push to a registry -> reference the image.

### Option A: Build with Apple `container` (macOS, no Docker Desktop)

```zsh
container build --arch arm64 -t <your-registry>/openshell-dev-base:latest ./images/base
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
