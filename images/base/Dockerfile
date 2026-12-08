# openshell-dev base image (Apple Silicon MicroVM / Linux gateways)
#
# Fedora 45 userspace (Red Hat's community distribution) with the
# slow-moving OS layer only (shell, git, build toolchain, mise). Everything
# fast-moving (Node, Python, Go, Rust, coding harnesses) is installed in the
# writable /sandbox overlay via guest/mise/config.toml at runtime.
#
# Conventions (see docs/gotchas.md):
#   - The workspace is /sandbox; the workload's HOME is /sandbox.
#   - The sandbox identity (uid 1000 by default, or the image's sandbox
#     account) is created/preserved by the OpenShell driver -- do not set USER.
#   - /usr is read-only under Landlock at runtime; keep this image minimal.
#   - Pin the base image digest for reproducible builds. The pinned digest is
#     the OCI index for tag "45" (linux/arm64, linux/amd64, linux/s390x,
#     linux/ppc64le). Fedora ships a new release roughly twice a year with
#     ~13 months of support -- re-pin to the next release when bumping.

FROM registry.fedoraproject.org/fedora:45@sha256:e47224dc2e5474e008d24ee460bd85cc94ff0c1d746504b9e55fa5de5c34767b

# Shell essentials, git, and the build toolchain so userland installs
# (mise/uv/cargo) never stall against a read-only /usr.
RUN dnf install -y \
    ca-certificates curl \
    git openssh-clients \
    tmux zsh \
    ripgrep jq \
    tar xz zstd unzip \
    procps-ng \
    gcc gcc-c++ make pkg-config \
    openssl-devel libffi-devel zlib-devel sqlite-devel \
    && dnf clean all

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

# Activate mise for interactive bash/zsh login shells. Fedora's zsh reads the
# global /etc/zshrc (there is no /etc/zsh/zshrc as on Debian).
RUN printf '%s\n' \
      'if command -v mise >/dev/null 2>&1; then' \
      '  eval "$(mise activate bash)"' \
      'fi' > /etc/profile.d/mise.sh \
    && printf '\nif command -v mise >/dev/null 2>&1; then eval "$(mise activate zsh)"; fi\n' \
      >> /etc/zshrc
