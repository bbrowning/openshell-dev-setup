FROM nvcr.io/nvidia/base/ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8

# 1. Core shell, terminal, git, networking, and inspection tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget gnupg locales tzdata \
    git git-lfs openssh-client \
    tmux zsh bash-completion vim nano less \
    ripgrep fd-find jq fzf bat tree file rsync \
    unzip zip tar xz-utils zstd patch diffutils \
    procps psmisc lsof strace \
    # 2. Compilers & C headers so mise/uv/cargo/npm native builds succeed on read-only /usr
    build-essential pkg-config cmake ninja-build \
    autoconf automake libtool m4 \
    libssl-dev zlib1g-dev libbz2-dev libreadline-dev \
    libsqlite3-dev libffi-dev liblzma-dev libyaml-dev \
    && locale-gen en_US.UTF-8 \
    # Ubuntu packages fd-find and bat as fdfind/batcat; symlink standard names expected by agents
    && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
    && ln -sf /usr/bin/batcat /usr/local/bin/bat \
    && rm -rf /var/lib/apt/lists/*

# 3. Install mise system-wide (its data, cache, and shims live in writable /home/sandbox)
RUN curl -fsSL https://mise.jdx.dev/install.sh | MISE_INSTALL_PATH=/usr/local/bin/mise sh

# 4. Expose mise shims and ~/.local/bin globally for non-interactive SSH,
#    openshell sandbox exec, and coding-agent subprocesses
ENV MISE_DATA_DIR=/home/sandbox/.local/share/mise \
    MISE_CACHE_DIR=/home/sandbox/.cache/mise \
    MISE_CONFIG_DIR=/home/sandbox/.config/mise \
    PATH="/home/sandbox/.local/share/mise/shims:/home/sandbox/.local/bin:${PATH}"

# 5. Activate mise for interactive bash/zsh login shells
RUN printf '%s\n' \
      'if command -v mise >/dev/null 2>&1; then' \
      '  eval "$(mise activate bash)"' \
      'fi' > /etc/profile.d/mise.sh \
    && printf '\nif command -v mise >/dev/null 2>&1; then eval "$(mise activate zsh)"; fi\n' \
      >> /etc/zsh/zshrc
