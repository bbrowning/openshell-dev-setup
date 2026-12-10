# Minimal interactive bash config for OpenShell dev sandboxes.
# The sandbox account's shell is bash (driver account defaults), so this is
# the file every entry path reads -- tmux panes and `ssh <sandbox>` without a
# command are LOGIN shells (.bash_profile), `bash`/`sandbox exec` are covered
# by .bashrc directly. (No editor is baked into the base image.)
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

export PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"

HISTFILE="$HOME/.bash_history"
HISTSIZE=50000
HISTFILESIZE=50000
HISTCONTROL=ignoreboth        # ignore dups and leading-space commands
shopt -s histappend
# Approximate SHARE_HISTORY: append each command immediately, read others' lines each prompt
PROMPT_COMMAND='history -a; history -n; '"${PROMPT_COMMAND:-}"

# Include hostname (\h) for iTerm2 Automatic Profile Switching
PS1='\[\e[36m\]\u@\h\[\e[0m\] \[\e[34m\]\w\[\e[0m\] \$ '

if command -v mise >/dev/null 2>&1; then
  eval "$(mise activate bash)"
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
