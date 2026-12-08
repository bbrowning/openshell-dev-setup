# openshell-dev base image (Apple Silicon MicroVM / Linux gateways)
#
# Ubuntu 26.04 userspace with the slow-moving OS layer only (shell, git,
# build toolchain, mise). Everything fast-moving (Node, Python, Go, Rust,
# coding harnesses) is installed in the writable /sandbox overlay via
# guest/mise/config.toml at runtime.
#
# Conventions (see docs/gotchas.md):
#   - The workspace is /sandbox; the workload's HOME is /sandbox.
#   - The sandbox identity (uid 1000 by default, or the image's sandbox
#     account) is created/preserved by the OpenShell driver -- do not set USER.
#   - /usr is read-only under Landlock at runtime; keep this image minimal.
#   - Pin the base image digest for reproducible builds.

FROM nvcr.io/nvidia/base/ubuntu:26.04@sha256:a2172e9cbe9328f5dd76a2c1cd28a9ef14623651726f5272113ac28a599ecb55

ENV DEBIAN_FRONTEND=noninteractive

# Shell essentials, git, and the build toolchain so userland installs
# (mise/uv/cargo) never stall against a read-only /usr.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    git openssh-client \
    tmux zsh \
    ripgrep jq \
    tar xz-utils zstd unzip \
    procps \
    build-essential pkg-config \
    libssl-dev libffi-dev zlib1g-dev libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

# Install mise system-wide (its data, cache, and shims live in writable
# /sandbox/.local/share/mise by default -- do not override MISE_*_DIR).
# Pin MISE_VERSION; the installer fetches and verifies checksums for it.
RUN curl -fsSL https://mise.jdx.dev/install.sh \
    | MISE_INSTALL_PATH=/usr/local/bin/mise MISE_VERSION=2026.12.5 sh

# mise's data/cache/config dirs already default to $HOME/.local/... under
# HOME=/sandbox, so no MISE_*_DIR variables are set. The vm driver ignores
# Dockerfile ENV values (PATH comes from the guest bootstrap), but Docker and
# Podman gateways apply image ENV to the workload -- keep the shims on PATH
# there. Login shells get the same PATH via /etc/profile.d/mise.sh below.
ENV PATH="/sandbox/.local/share/mise/shims:/sandbox/.local/bin:${PATH}"

# Activate mise for interactive bash/zsh login shells.
RUN printf '%s\n' \
      'if command -v mise >/dev/null 2>&1; then' \
      '  eval "$(mise activate bash)"' \
      'fi' > /etc/profile.d/mise.sh \
    && printf '\nif command -v mise >/dev/null 2>&1; then eval "$(mise activate zsh)"; fi\n' \
      >> /etc/zsh/zshrc
