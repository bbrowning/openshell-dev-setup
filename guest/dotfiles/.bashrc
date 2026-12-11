# Minimal interactive bash config for OpenShell dev sandboxes.
# The sandbox account's shell is bash (driver account defaults), so this is
# the file every entry path reads -- tmux panes and `ssh <sandbox>` without a
# command are LOGIN shells (.bash_profile), `bash`/`sandbox exec` are covered
# by .bashrc directly. (The Fedora base layer already ships vim-minimal's `vi`,
# so interactive `git commit` works; no richer editor is baked in --
# images/base/README.md lists what else is excluded.)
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

# --- Self-hosted LLM contract (providers/README.md section 1) ---
# ~/.llm.env is generated on the Mac and uploaded (docs/tier1.md section 4);
# it exports LLM_BASE_URL. LLM_API_KEY is the inert placeholder
# injected by provider attach -- the real key is only ever stamped on the
# wire by the gateway proxy. Harness wiring is deliberately NOT here: this
# file is generic guest infrastructure, and pointing a harness at the
# contract is yours to do per its own docs (docs/tier1.md section 5).
# ~/.llm.env is generated and gitignored, so personal harness env exports
# (e.g. ANTHROPIC_BASE_URL) ride that file, not this one. (ANTHROPIC_API_KEY
# is NOT personal wiring: it arrives from provider attach with the x-api-key
# placement -- never alias $LLM_API_KEY into it.)
[ -f ~/.llm.env ] && source ~/.llm.env
