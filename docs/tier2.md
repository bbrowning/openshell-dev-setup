# Tier 2: The Blast Chamber

> **Status: DRAFT -- designed, never executed end-to-end.** Do not follow this
> runbook yet. Issues found in review (2026-12-11) that must be fixed before
> this graduates:

- **Sequencing:** section 2's "one-time per gateway" block includes per-sandbox steps (`~/.llm.env` upload, provider attaches) that reference `tier2-<slug>` before section 3 creates the sandbox; the "skip to the last line" shortcut also drops the `.llm.env` upload for Tier-1-first users.
- **Claude Code preflight:** `policies/tier1.yaml` allows the startup probes (`platform.claude.com`, `api.anthropic.com` -- hard-exit on failure), but nothing here does; the `claude --dangerously-skip-permissions` example would die at startup until probe-only rules are merged.
- **`dev-registries.yaml`:** missing the Sigstore/GitHub TUF trust roots that `tier1.yaml` declares mandatory for aqua-backend installs, and its `cargo`/`rustup` `binaries` paths do not match this image (real kernel paths: `/sandbox/.cargo/bin/cargo`, `/sandbox/.cargo/bin/rustup`).
- **Duplicate import:** section 1 re-imports the `github` profile for users who already imported this repo's copy during Tier 1 setup (import is create-only).
- **`<slug>` vs `$SLUG`:** literal placeholder in section 2, shell variable in section 3 -- copy-paste hazard.
- **`git push origin main` sanity check** only exercises the proxy on an https-cloned repo (bundle-seeded repos have a file-path `origin`).

N ephemeral sandboxes — one per risky task — for `--yolo` agent runs and untrusted code. Default-deny egress; nothing works unless a provider you attached grants it. When the task is done, you harvest a `git bundle` over SSH into Tier 1 and delete the sandbox.

> Naming: always `tier2-<slug>` (e.g. `tier2-pr-123`, `tier2-dep-fuzz`). The prefix drives iTerm2 profile switching ([`docs/iterm2.md`](iterm2.md)) and keeps `openshell sandbox list` readable when you have several in flight.

## What Tier 2 gives you

| Property | Setting |
| --- | --- |
| Egress | **Default-deny** (`network_policies: {}`); providers' endpoint layers are composed on top |
| Credentials | Your self-hosted LLM endpoint (or spend-capped hosted key) + a **read-only, public-repos-only** GitHub PAT so `gh` works |
| Persistence | Ephemeral — treat the overlay as scratch; source of truth is Tier 1 after harvest |
| Agent mode | `--dangerously-skip-permissions` / full YOLO |
| Host access | None — no bind mounts, no agent forwarding; code leaves only via `git bundle`/patch over SSH |

## 1. One-time per gateway: the read-only public-repo PAT

Coding assistants shell out to `gh` constantly. Give Tier 2 a PAT that can only do reads of public data:

1. GitHub Settings → Developer settings → Fine-grained tokens → **Generate new token**:
   - **Repository access:** *Public repositories (read-only)* — a built-in mode; cannot reach private repos.
   - **Permissions:** `Contents: Read-only`, `Metadata: Read-only` (mandatory). No write permissions of any kind.
   - **Expiration:** 30–90 days.
2. Lint and import this repo's copy of the `github` profile once per gateway, then create the provider. Import this copy, not the upstream `--url` profile -- the upstream `binaries` never match mise-installed `gh` on this image (`/sandbox/.local/share/mise/installs/gh/**/bin/gh`); on a default-deny tier that denies `gh` outright, including the `gh api rate_limit` sanity check below:
   ```zsh
   openshell profile lint   -f providers/github.profile.yaml
   openshell profile import -f providers/github.profile.yaml --global
   security add-generic-password -a "$USER" -s openshell-github-tier2 -w
   GITHUB_TOKEN="$(security find-generic-password -s openshell-github-tier2 -w)" \
     openshell provider create --name github-public-ro --type github --credential GITHUB_TOKEN
   ```
   The profile allows clone/fetch over HTTPS and read-only REST/GraphQL to `api.github.com`, and denies `git push`. Leave it at that -- never merge either push snippet (`github-push-account.yaml.example` or `github-push.yaml.example`) on a Tier 2 sandbox. The Tier 1 and Tier 2 providers must be different tokens; never reuse the Tier 1 fork-scoped PAT here. If this gateway already imported the stock profile, see providers/README.md section 2 for the `profile export` / `profile update` path.

## 2. One-time per gateway: the self-hosted LLM provider (harness X, model Y)

You can spin up Tier 2 with any harness pointed at any of your self-hosted models; the mechanics are always the same (full detail in [`providers/README.md`](../providers/README.md) section 3). The endpoint hostname is company-internal, so the real profile is generated from the committed template -- but it is not a secret: it rides the plain `OPENSHELL_LLM_HOST` env var you set up on the Mac ([`providers/README.md`](../providers/README.md) section 1; Tier 1 section 4). If you already set up the `llm` provider for Tier 1 on this gateway, everything below except the attach is done; skip to the last line.

1. Generate the real (gitignored) profiles from the committed templates (`<llm-host>` is their only substitution, from the `OPENSHELL_LLM_HOST` env var):
   ```zsh
   sed -e "s|<llm-host>|$OPENSHELL_LLM_HOST|g" providers/llm-selfhosted.profile.yaml \
     > providers/llm-selfhosted.profile.local.yaml
   sed -e "s|<llm-host>|$OPENSHELL_LLM_HOST|g" providers/llm-selfhosted-anthropic.profile.yaml \
     > providers/llm-selfhosted-anthropic.profile.local.yaml
   ```
   - `endpoints[].host` = the exact host your harnesses use (any harness base URL must match it, gotcha #8); the generated profiles equal `$OPENSHELL_LLM_HOST`.
   - `binaries` = globs of the launchers that may reach the endpoint. The templates cover Node and Python harnesses plus officially-installed harness CLIs (`/sandbox/.local/bin/*`, `/sandbox/.local/share/claude/versions/*`); add more lines if your harness is something else.
2. Lint, import (once per gateway), create, attach, and push the contract into the guest (`provider attach` delivers only the placeholders, so the endpoint root rides `~/.llm.env`, sourced by the `.bashrc` you upload in section 3):
   ```zsh
   openshell profile lint -f providers/llm-selfhosted.profile.local.yaml
   openshell profile import -f providers/llm-selfhosted.profile.local.yaml
   openshell profile lint -f providers/llm-selfhosted-anthropic.profile.local.yaml
   openshell profile import -f providers/llm-selfhosted-anthropic.profile.local.yaml
   LLM_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
     openshell provider create --name llm --type llm-selfhosted --credential LLM_API_KEY
   ANTHROPIC_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
     openshell provider create --name llm-anthropic --type llm-selfhosted-anthropic --credential ANTHROPIC_API_KEY
   printf 'export LLM_BASE_URL=https://%s\n' "$OPENSHELL_LLM_HOST" > /tmp/.llm.env
   openshell sandbox upload tier2-<slug> /tmp/.llm.env /sandbox/
   openshell sandbox provider attach tier2-<slug> llm --wait
   openshell sandbox provider attach tier2-<slug> llm-anthropic --wait
   ```

Notes for mixing harnesses and models:

- One provider = one credential placement + one endpoint host. The same secret ships as two providers when the harness mix spans wire formats: `llm` (Bearer, OpenAI-wire clients) and `llm-anthropic` (x-api-key; [`providers/README.md`](../providers/README.md) section 1). Two models behind the same host and key = same provider, just a different `OPENAI_MODEL`/`--model` flag at launch — nothing to re-attach. Two endpoints = two providers; attach both.
- Claude Code against a self-hosted endpoint: launch with `ANTHROPIC_BASE_URL="http://127.0.0.1:8787"` only (the scrub proxy, started by the uploaded `.bashrc` — gotcha #23); its `ANTHROPIC_API_KEY` arrives from attaching `llm-anthropic` — see the pointer table in [`providers/README.md`](../providers/README.md) section 3.
- New harness, first run: set `enforcement: audit` in the profile endpoints while you discover which hosts/paths it hits, watch `openshell logs tier2-<slug> --source sandbox`, then flip to `enforce` and re-import.
- The harness itself installs at spin-up time: `mise use -g npm:@anthropic-ai/claude-code@latest`, or `mise use -g python:aider-chat@latest`, etc. — no image rebuild needed.

## 3. Spin up a blast chamber

```zsh
SLUG=my-risky-task   # or: pr-1234, dep-bump, spike-xyz

openshell sandbox create --name tier2-$SLUG --detach \
  --policy policies/tier2-yolo.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest
openshell sandbox ssh-config tier2-$SLUG >> ~/.ssh/config

openshell sandbox exec -n tier2-$SLUG -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin
openshell sandbox upload tier2-$SLUG ./guest/mise/config.toml /sandbox/.config/mise/
openshell sandbox upload tier2-$SLUG ./guest/dotfiles/.bashrc       /sandbox/
openshell sandbox upload tier2-$SLUG ./guest/dotfiles/.bash_profile /sandbox/
openshell sandbox upload tier2-$SLUG ./guest/dotfiles/.tmux.conf /sandbox/
# The LLM scrub proxy (docs/gotchas.md #23): started idempotently by the
# .bashrc above; in a YOLO sandbox it is what keeps attacker-planted
# placeholder-shaped strings from bricking the agent's own requests.
openshell sandbox upload tier2-$SLUG ./guest/llm-scrubd.py /sandbox/.local/bin/

# Providers: self-hosted LLM (required) + read-only public GitHub (optional but handy)
openshell sandbox provider attach tier2-$SLUG llm --wait
openshell sandbox provider attach tier2-$SLUG github-public-ro --wait
```

### Seed the repo in without mounting anything

```zsh
# On the host (or in Tier 1), one line: bundle the repo and push it over SSH
git -C /path/to/repo bundle create - HEAD \
  | ssh openshell-tier2-$SLUG.default 'cat > /sandbox/seed.bundle'
ssh openshell-tier2-$SLUG.default 'git clone /sandbox/seed.bundle /sandbox/repo'
```

(For "clone an untrusted public PR" you don't need a bundle at all — the attached read-only GitHub provider lets `git clone https://github.com/org/repo` work, which is exactly what you want for external contributions.)

### Toolchain install needs a temporary registry opening

Default-deny means `mise install` fails as-is. Merge the registry fragment, install, then restore:

```zsh
openshell policy get tier2-$SLUG --base > policies/tier2-$SLUG.local.yaml
# ...merge policies/network-snippets/dev-registries.yaml into its network_policies...
openshell policy lint policies/tier2-$SLUG.local.yaml
openshell policy set tier2-$SLUG --policy policies/tier2-$SLUG.local.yaml --wait
openshell sandbox exec -n tier2-$SLUG -- /usr/local/bin/mise install

# Restore default-deny (provider layers survive `policy set`; only the base is replaced)
openshell policy set tier2-$SLUG --policy policies/tier2-yolo.yaml --wait
```

Already-installed tools keep working after the restore — they just can't fetch new dependencies anymore, which is the state you want for a YOLO run. If the agent needs `npm install` of its own during the run, decide per-task whether to leave the registry policy in place; understand that this also gives the agent a package-install channel (dependency-confusion/exfil surface). Keep `policies/tier2-$SLUG.local.yaml` out of git (already covered by `*.local.yaml` in `.gitignore`); delete it when the run is done.

### Run it

```zsh
ssh openshell-tier2-$SLUG.default -t 'tmux -CC new -A -s dev'
# inside:
cd /sandbox/repo
ANTHROPIC_BASE_URL="http://127.0.0.1:8787" claude --dangerously-skip-permissions
# other harnesses: same address, per providers/README.md section 3
# (the .bashrc already started llm-scrubd.py; verify with:
#  curl -s http://127.0.0.1:8787/v1/models -H "Authorization: Bearer $LLM_API_KEY")
```

Sanity checks before walking away (2 minutes):

```zsh
ssh openshell-tier2-$SLUG.default 'curl -sS --connect-timeout 5 --max-time 8 https://example.com'   # expect a proxy denial
ssh openshell-tier2-$SLUG.default 'gh api rate_limit'                                # expect 200 (read-only token)
ssh openshell-tier2-$SLUG.default 'git push origin main'                             # expect denial (git-receive-pack blocked)
```

## 4. Harvest and destroy

From the host or Tier 1. `REPO`/`DST_REPO` adjust to where the repo lives in each sandbox (Tier 2 seeds at `/sandbox/repo`, Tier 1 keeps repos under `/sandbox/repos/<name>`):

```zsh
SRC_HOST=openshell-tier2-$SLUG.default
DST_HOST=openshell-tier1.default
REPO=/sandbox/repo                 # path inside the Tier 2 sandbox
DST_REPO=/sandbox/repos/<repo>     # path inside the Tier 1 sandbox

ssh "$SRC_HOST" "git -C $REPO bundle create - HEAD" \
  | ssh "$DST_HOST" "set -e
      TMP=\$(mktemp /tmp/harvest.XXXXXX.bundle)
      trap 'rm -f \"\$TMP\"' EXIT
      cat > \"\$TMP\"
      git -C $DST_REPO fetch \"\$TMP\" HEAD:refs/heads/harvest/tier2-$SLUG"

ssh "$DST_HOST" "git -C $DST_REPO log --stat refs/heads/harvest/tier2-$SLUG"
```

Review the harvested branch in Tier 1 like any other PR. The bundle lands as `refs/heads/harvest/tier2-$SLUG` -- nothing is merged or checked out automatically. To harvest a branch other than `HEAD`, replace `HEAD` in both commands with the branch name (e.g. `feature/fix`) and use a destination ref like `refs/heads/harvest/tier2-$SLUG/feature-fix` (slashes are fine on the refspec's source side; keep the destination side simple). Then:

```zsh
openshell sandbox exec -n tier2-$SLUG -- sync
openshell sandbox stop tier2-$SLUG
openshell sandbox delete tier2-$SLUG
```

Delete is the security boundary: overlay.ext4 and the sandbox's internal state are removed; the harvested bundle in Tier 1 is all that survives. Remove the `openshell-tier2-$SLUG.default` block from `~/.ssh/config` if you like — a stale alias is unusable anyway (gotcha #10).

## 5. Hard limits, by design

- No GitHub push, ever. Work leaves Tier 2 as a bundle/patch and enters Tier 1 as a reviewable branch.
- No cloud/prod credentials of any kind. No exceptions, no "just this once".
- No host mounts, no agent forwarding, no Tier 0 access of any kind.
- Egress additions go through `policy set` on the live sandbox with your explicit review — not by loosening `tier2-yolo.yaml` for a one-off.
- Unlimited N: `tier2-pr-1`, `tier2-pr-2`, `tier2-dep-fuzz` ... each is independent; none shares credentials with Tier 1.
