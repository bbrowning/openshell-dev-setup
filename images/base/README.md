# Base Sandbox Image

This image provides a full-featured, slow-moving OS layer on Ubuntu 26.04 (`nvcr.io/nvidia/base/ubuntu:26.04`) with:

- Terminal and shell essentials (`tmux`, `zsh`, `git`, `ripgrep`, `fd`, `bat`, `jq`, `fzf`, `rsync`).
- Common C compilers and development headers (`build-essential`, `cmake`, `libssl-dev`, `libffi-dev`, `libsqlite3-dev`, etc.) so userland toolchains never stall against a read-only `/usr`.
- `mise` installed at `/usr/local/bin/mise`, with `/home/sandbox/.local/share/mise/shims` on global `PATH`.

Everything fast-moving (Node, Python, Go, Rust, `uv`, `gh`, coding harnesses) is installed in writable `/home/sandbox` via `guest/mise/config.toml` so it can be upgraded in place without rebuilding this image.

## Building

This `Dockerfile` contains no architecture-hardcoded URLs and builds cleanly for both `linux/arm64` (Apple Silicon MicroVMs) and `linux/amd64` (Linux/remote gateways).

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
