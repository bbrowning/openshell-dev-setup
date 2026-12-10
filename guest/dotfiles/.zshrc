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

# --- Self-hosted LLM contract (providers/llm-selfhosted.profile.yaml) ---
# ~/.llm.env is generated on the Mac from the Keychain and uploaded
# (docs/tier1.md section 4); it exports LLM_BASE_URL=https://<internal-host>.
# LLM_API_KEY is the openshell:resolve: placeholder injected by provider
# attach -- the real key is only ever stamped on the wire by the gateway proxy.
[ -f ~/.llm.env ] && source ~/.llm.env

# Claude Code against the self-hosted endpoint: no per-launch setup needed,
# same as running it on the host. The base URL host must equal the profile's
# endpoints[].host (gotcha #8); the key value is the inert placeholder.
export ANTHROPIC_API_KEY="$LLM_API_KEY"
export ANTHROPIC_BASE_URL="$LLM_BASE_URL"
