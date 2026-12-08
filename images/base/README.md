# Base Sandbox Image

This image provides a full-featured, slow-moving OS layer on Ubuntu 26.04 (`nvcr.io/nvidia/base/ubuntu:26.04`) with:

- Terminal and shell essentials (`tmux`, `zsh`, `git`, `ripgrep`, `fd`, `bat`, `jq`, `fzf`, `rsync`).
- Common C compilers and development headers (`build-essential`, `cmake`, `libssl-dev`, `libffi-dev`, `libsqlite3-dev`, etc.) so userland toolchains never stall against a read-only `/usr`.
- `mise` installed at `/usr/local/bin/mise`, with `/home/sandbox/.local/share/mise/shims` on global `PATH`.

Everything fast-moving (Node, Python, Go, Rust, `uv`, `gh`, coding harnesses) is installed in writable `/home/sandbox` via `guest/mise/config.toml` so it can be upgraded in place without rebuilding this image.

## Building

This `Dockerfile` contains no architecture-hardcoded URLs and builds cleanly for both `linux/arm64` (Apple Silicon MicroVMs) and `linux/amd64` (Linux/remote gateways).

### Option A: Build with Apple `container` (macOS, no Docker Desktop)

```zsh
container build --arch arm64 -t <your-registry>/openshell-dev-base:latest ./images/base
container image push <your-registry>/openshell-dev-base:latest
```

### Option B: Multi-arch build with Docker Buildx / Podman

```sh
docker buildx build \
  --platform linux/arm64,linux/amd64 \
  -t <your-registry>/openshell-dev-base:latest \
  --push \
  ./images/base
```

### Option C: Local Dockerfile via OpenShell (if supported by your active driver)

```zsh
openshell sandbox create --name tier2-test --detach \
  --from ./images/base/Dockerfile \
  --policy ./policies/base.yaml
```

> **Note:** When using the macOS `vm` driver, verify whether your OpenShell version supports building from a local `Dockerfile` or requires a registry image reference. If a registry image is required, push to an internal registry and set `default_image` in `~/.config/openshell/gateway.toml` or pass `--from <image-ref>`.
