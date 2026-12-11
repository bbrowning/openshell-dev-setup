# iTerm2 Automatic Profile Switching

OpenShell's VM guest init sets the guest hostname from `OPENSHELL_SANDBOX` (the sandbox name, sanitized to `[A-Za-z0-9.-]`). That means naming sandboxes with tier prefixes (`tier1`, `tier1-*`, `tier2-*`) lets iTerm2 visually distinguish trust levels automatically -- even over `ssh` + `tmux -CC`. Note the glob shape: match `tier1*`, not `tier1-*`, or a sandbox named exactly `tier1` silently gets no profile.

## Setup

1. Ensure your guest shell integrates with iTerm2 Shell Integration or reports the hostname in the prompt/title (see `guest/dotfiles/.bashrc`).
2. In iTerm2, create two profiles with distinct visual cues (for example, a subtle yellow tab/badge for **Tier 1** and a red tab/badge for **Tier 2**).
3. Under **Profiles -> Advanced -> Automatic Profile Switching**, add rules:
   - **Tier 1 profile:** `tier1*`
   - **Tier 2 profile:** `tier2*`
4. Connect using `ssh openshell-tier2-work.default -t 'tmux -CC new -A -s dev'` (replace the host alias with your sandbox's `openshell-<name>.<workspace>`).

When you switch tabs or windows between your host Mac, a Tier 1 sandbox, and a Tier 2 sandbox, iTerm2 switches profiles automatically.
