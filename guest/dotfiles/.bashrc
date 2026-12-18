# Minimal interactive bash config for OpenShell dev sandboxes.
# The sandbox account's shell is bash (driver account defaults), so this is
# the file every entry path reads -- tmux panes and `ssh <sandbox>` without a
# command are LOGIN shells (.bash_profile), `bash`/`sandbox exec` are covered
# by .bashrc directly. (The Fedora base layer already ships vim-minimal's `vi`,
# so interactive `git commit` works; no richer editor is baked in --
# images/base/README.md in openshell-sandbox-catalog lists what else is excluded.)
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

# --- In-guest LLM scrub proxy (docs/gotchas.md #23) ---
# The supervisor 403s any LLM request whose body carries a placeholder-shaped
# string, and harnesses replay their full history every turn -- one stray
# string anywhere in agent reach bricks the session. llm-scrubd.py is the
# wire-level fix: harnesses point at http://127.0.0.1:8787
# (providers/README.md section 3), and it mangles exactly the offending body
# spans on the way out (headers pass through verbatim; everything is derived
# from the placeholder env vars at startup -- no patterns in any file).
# Idempotent start: port already served or no LLM contract -> nothing happens.
if [ -n "$LLM_BASE_URL" ] && ! (exec 3<>"/dev/tcp/127.0.0.1/8787") 2>/dev/null; then
  if command -v python3 >/dev/null 2>&1 && [ -f "$HOME/.local/bin/llm-scrubd.py" ]; then
    (setsid nohup python3 "$HOME/.local/bin/llm-scrubd.py" \
       </dev/null >>"$HOME/.llm-scrubd.log" 2>&1 &)
    # brief readiness wait so a harness launched right after this line works
    n=0
    while [ "$n" -lt 30 ] && ! (exec 3<>"/dev/tcp/127.0.0.1/8787") 2>/dev/null; do
      sleep 0.1; n=$((n+1))
    done
  fi
fi
