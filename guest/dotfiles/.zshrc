# Minimal interactive zsh config for OpenShell dev sandboxes
# (no editor is baked into the base image; install one with mise if you want it)
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

export PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"

HISTFILE="$HOME/.zsh_history"
HISTSIZE=50000
SAVEHIST=50000
setopt APPEND_HISTORY SHARE_HISTORY HIST_IGNORE_DUPS HIST_IGNORE_SPACE

# Include hostname (%m = OPENSHELL_SANDBOX) for iTerm2 Automatic Profile Switching
PROMPT='%F{cyan}%n@%m%f %F{blue}%~%f %# '

if command -v mise >/dev/null 2>&1; then
  eval "$(mise activate zsh)"
fi

alias ll='ls -lah'
alias gs='git status -sb'
