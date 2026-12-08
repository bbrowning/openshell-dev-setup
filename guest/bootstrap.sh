#!/usr/bin/env bash
# Idempotent first-boot setup run inside an OpenShell sandbox.
# Copies mise config and dotfiles into /home/sandbox without clobbering
# existing user files unless --force is passed.

set -euo pipefail

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${HOME:-/home/sandbox}"

copy_file() {
  local src="$1"
  local dst="$2"
  mkdir -p "$(dirname "$dst")"
  if [[ -e "$dst" && "$FORCE" -eq 0 ]]; then
    echo "skip: $dst already exists (pass --force to overwrite)"
  else
    cp "$src" "$dst"
    echo "installed: $dst"
  fi
}

mkdir -p "$HOME_DIR/.local/bin" "$HOME_DIR/.config/mise"

copy_file "$SCRIPT_DIR/mise/config.toml" "$HOME_DIR/.config/mise/config.toml"
copy_file "$SCRIPT_DIR/dotfiles/.tmux.conf" "$HOME_DIR/.tmux.conf"
copy_file "$SCRIPT_DIR/dotfiles/.zshrc" "$HOME_DIR/.zshrc"

if [[ ! -e "$HOME_DIR/.gitconfig" ]]; then
  echo "note: create $HOME_DIR/.gitconfig from $SCRIPT_DIR/dotfiles/.gitconfig.example"
fi

if command -v mise >/dev/null 2>&1; then
  echo "mise found at $(command -v mise)."
  echo "Once package-registry egress is enabled, run: mise install"
else
  echo "warning: mise not found on PATH (ensure the base image includes mise)"
fi
