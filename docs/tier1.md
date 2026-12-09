# Tier 1: The Daily Driver

One long-lived sandbox -- `tier1-daily` -- for everything you would have done on your Mac before sandboxing became the default. Broad public-dev-surface HTTPS egress (git hosts, package registries, cloud APIs, AI endpoints, docs -- see the `web_broad` rule), multiple repos, coding assistants in auto-approve mode, fork-scoped push access, your self-hosted LLM endpoint. Tier 0 (the host Mac) keeps the browser, Slack, signing, master keys, and anything prod.

> Where the line is: Tier 1 is for work you trust enough to run with internet access and auto-approved agent actions — but it is still a sandbox. Untrusted repos, sketchy dependencies, and `--dangerously-skip-permissions` belong in [`docs/tier2.md`](tier2.md). Cloud consoles, prod credentials, release signing, and org admin live on Tier 0 only.

Work through section 1 in order. Each step assumes the previous ones are done; the two mistakes first-timers make are attaching providers before the sandbox exists, and running `mise install` before the policy allows it (both now handled below).

## What Tier 1 gives you

| Property | Setting |
| --- | --- |
| Egress | Broad recursive-wildcard allowlist over the public dev surface on port 443 (`protocol: rest`, `access: full`, every binary); universal `**` hosts are rejected by the linter (`policies/tier1-daily.yaml`) |
| Credentials | Self-hosted LLM provider + fine-grained fork-scoped GitHub PAT (push to your forks only) |
| Persistence | One persistent sandbox; repos under `/sandbox/repos/`; overlay survives stop/start |
| Agent mode | Auto-approve / relaxed -- agents commit, push to your forks, open draft PRs |
| Host access | None -- no bind mounts, no SSH agent forwarding; edit via TRAMP/`ssh`, harvest via push |

## 1. One-time gateway setup

1. **Gateway** -- the control plane: it runs your sandboxes, and it (not the sandbox) holds your credentials and injects them at its proxy so agents never see real keys. Prereq: a supported host (Apple Silicon macOS via the `vm` driver, or remote/Linux). Do: follow [`gateway/macos-vm/README.md`](../gateway/macos-vm/README.md) (or remote-or-linux), then confirm with `openshell status` that the gateway is healthy. Everything else on this page fails in confusing ways before this works.

2. **GitHub token** -- a fine-grained PAT, *only your forks*, contents + pull-requests read/write, Workflows off, 30-90 day expiry (full recipe, including what the permissions mean, is in [`providers/README.md`](../providers/README.md) section 2a). Why now: `openshell provider create --credential GITHUB_TOKEN` (step 4) reads the token from your environment at that moment. **Never paste the literal token into a command line** (or export it with the value inline) -- your shell history and `ps` are not secret stores. Instead, keep the token in a 600-mode file (or your OS keychain) and hand it over via command substitution:
   ```zsh
   # token lives in ~/secrets/github-token (chmod 600); history records only the substitution
   export GITHUB_TOKEN="$(cat ~/secrets/github-token)"
   # or, without exporting beyond this one command:
   GITHUB_TOKEN="$(cat ~/secrets/github-token)" openshell provider create --name github --type github --credential GITHUB_TOKEN
   ```
   Other stores work the same way: `security find-generic-password -s openshell-github -w` (macOS Keychain), `fnox exec -- openshell provider create ...` if you keep secrets in fnox, or your password manager's CLI. The gateway stores it; the guest only ever sees an `openshell:resolve:env:GITHUB_TOKEN` placeholder. Unset afterwards with `unset GITHUB_TOKEN` if you exported it just for this.

3. **Create the sandbox** -- unpacks the pinned base image (`ghcr.io/bbrowning/openshell-dev-base`) with the creation-time network/filesystem policy. This is the moment image + policy freeze: the filesystem rules (writable `/sandbox`, Landlock, PTYs) cannot change afterwards; getting more space means a [VM-to-VM migration](lifecycle.md), not an in-place resize. Prereq: step 1 done, run from the repo root (the commands name `policies/tier1-daily.yaml` and `./guest/` relative paths). Do:
   ```zsh
   openshell sandbox create --name tier1-daily --detach \
     --policy policies/tier1-daily.yaml \
     --from ghcr.io/bbrowning/openshell-dev-base:latest

   # One-time per sandbox lifetime: append the SSH config block (alias openshell-tier1-daily.default).
   # ssh and the iTerm2 profile-switching rules key off `tier1-` in this alias.
   openshell sandbox ssh-config tier1-daily >> ~/.ssh/config
   ```
   Verify with `openshell sandbox list`. The sandbox exists from here on; if you change nothing else, everything from step 4 attaches to it.

4. **GitHub provider** -- four sub-steps; do them in order:
   - **Import the profile** (`profile lint` + `profile import --global`). A provider *profile* is the endpoint+binaries contract (which hosts, which request rules, which executables may use them). This repo ships `providers/github.profile.yaml`, edited for the Fedora+mise image -- the upstream `--url` profile's `binaries` never match mise-installed `gh` (`/sandbox/.local/share/mise/installs/gh/**/bin/gh`) and would silently deny GraphQL (many `gh` commands) here. Note `profile lint` talks to the gateway, so it needs step 1, and it checks the profile against the existing catalog. Import is create-only; if the stock profile is already imported, see providers/README.md section 2 for the export/update path.
     ```zsh
     openshell profile lint   -f providers/github.profile.yaml
     openshell profile import -f providers/github.profile.yaml --global
     ```
   - **Create the provider** -- a gateway-side credential record bound to that profile. Reads `GITHUB_TOKEN` (step 2) from your environment or prompts. Prereq: profile imported above.
     ```zsh
     openshell provider create --name github --type github --credential GITHUB_TOKEN
     ```
   - **Attach it to the sandbox** -- composes the profile's endpoint layer into the sandbox's effective policy and gives *new* processes the placeholder env var. Prereq: sandbox exists (step 3), provider created above. `--wait` blocks until the sandbox acknowledges, so the next command is safe.
     ```zsh
     openshell sandbox provider attach tier1-daily github --wait
     ```
   - **Enable push, per repo** -- without this, `git push` to github.com is denied everywhere (clone/fetch and REST are already covered: the provider allows clone/fetch, and `web_broad` grants full REST on `**.github.com` to every binary -- the profile's read-only REST does not narrow Tier 1, so the fork-scoped PAT's own scope is the write boundary). The snippet adds `git-receive-pack` + repo-scoped REST for exactly one repo. Repeat per fork you push to.
     ```zsh
     # Per repo you want push to: copy your live base policy, merge the snippet, reload
     openshell policy get tier1-daily --base > policies/tier1-daily.local.yaml
     # ...merge policies/network-snippets/github-push.yaml.example (replace <org>/<repo>)...
     openshell policy lint policies/tier1-daily.local.yaml   # offline check
     openshell policy set tier1-daily --policy policies/tier1-daily.local.yaml --wait
     ```
     `policy set` replaces the whole base policy, so always start from `policy get --base`; keep the filesystem/landlock/process sections byte-identical. `policies/tier1-daily.local.yaml` is gitignored via `*.local.yaml`.
   - Why GraphQL is separate: `web_broad` is `protocol: rest` and cannot authorize `/graphql`; only the profile's graphql endpoint can, which is why the mise `binaries` entry matters.

5. **Self-hosted LLM provider** -- the same pattern, for your own OpenAI-compatible endpoint (full detail in [`providers/README.md`](../providers/README.md) section 1). Why: the harness holds no API key; the gateway injects it per-request, per-binary, only at the endpoint you declare. Copy the template, edit `endpoints[].host` to your exact host and `binaries` to your harnesses' real paths (mise shims are not the path -- gotcha #11), lint, import, create, attach:
   ```zsh
   # edit providers/llm-selfhosted.profile.local.yaml: endpoints[].host, binaries
   openshell profile lint   -f providers/llm-selfhosted.profile.local.yaml
   openshell profile import -f providers/llm-selfhosted.profile.local.yaml
   CUSTOM_API_KEY="$(cat ~/secrets/llm-api-key)" openshell provider create --name llm --type llm-selfhosted --credential CUSTOM_API_KEY
   openshell sandbox provider attach tier1-daily llm --wait
   ```
   Your harness's base URL (e.g. `OPENAI_BASE_URL`) must use the exact `host` from the profile, or no credential is ever injected (gotcha #8).

## 2. Upload userland config and install the toolchain

The base image is an immutable OS baseline; everything fast-moving lives in writable `/sandbox`, uploaded here. Prereq: the sandbox exists (section 1, step 3). `/usr` is read-only, so do not fight it from the agent side instead.

```zsh
openshell sandbox exec -n tier1-daily -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin

# Trailing slashes on single-file destinations (gotcha #15)
openshell sandbox upload tier1-daily ./guest/mise/config.toml /sandbox/.config/mise/
openshell sandbox upload tier1-daily ./guest/dotfiles/.zshrc    /sandbox/
openshell sandbox upload tier1-daily ./guest/dotfiles/.tmux.conf /sandbox/

# No policy merge needed: policies/tier1-daily.yaml carries a `mise_tooling`
# block (read-only, bound to /usr/local/bin/mise) for the hosts mise itself
# resolves tools from (nodejs.org, go.dev, dl.google.com, github.com releases,
# mise's metadata endpoints), and its npmjs.org endpoint allows %2F so scoped
# packages like @anthropic-ai/claude-code install.
openshell sandbox exec -n tier1-daily -- /usr/local/bin/mise install
```

`guest/mise/config.toml` pins Node 22, Python 3.13, `uv`, Go, Rust, `gh`, `yq`, `ast-grep`, and `npm:@anthropic-ai/claude-code`. Verify with `openshell sandbox exec -n tier1-daily -- mise ls` (every pinned tool should show an installed version, not `MISSING`).

`.gitconfig.example` holds placeholders -- copy it, fill in your identity, upload the filled copy:

```zsh
cp guest/dotfiles/.gitconfig.example .gitconfig   # then edit
openshell sandbox upload tier1-daily ./.gitconfig /sandbox/
```

## 3. Day to day

```zsh
ssh openshell-tier1-daily.default -t 'tmux -CC new -A -s dev'   # iTerm2 (see docs/iterm2.md)

# Pause / resume (overlay.ext4 restarts with the sandbox; stopped sandboxes stay stopped)
openshell sandbox exec -n tier1-daily -- sync                   # flush first (stop flush is ~3s)
openshell sandbox stop tier1-daily
openshell sandbox start tier1-daily
```

Layout inside: keep repos in `/sandbox/repos/<name>`. This is one catch-all environment -- do not shard it per repo; use Tier 2 sandboxes for the work that needs separation.

Agent ergonomics:

- Auto-approve is appropriate here. The blast radius is (a) your forks, (b) anything on the open internet, (c) the spend on your LLM key. None of those are Tier 0 material.
- Agents that commit and push go through the fork-scoped PAT + per-repo push snippet. An agent cannot push anywhere else even if it tries -- the proxy, not the agent, holds the token.
- Long-running agents: leave them in tmux; detaches/reattaches survive Mac sleep (see [`docs/lifecycle.md`](lifecycle.md)).

## 4. What never goes in Tier 1

- Cloud/prod credentials of any kind (AWS/GCP/Azure keys, kubeconfigs, `~/.config/openshell` itself, prod DB URLs).
- Upstream-org push rights -- only your forks.
- Signing keys (GPG/SSH release signing), YubiKey material -- Tier 0 only.
- Untrusted third-party code you haven't reviewed -- make a `tier2-<slug>` instead ([`docs/tier2.md`](tier2.md)).

## 5. iTerm2 profile switching

Name starts with `tier1-`, so the [`docs/iterm2.md`](iterm2.md) Automatic Profile Switching rule (`tier1-*` → yellow-ish "trusted" profile, `tier2-*` → red-ish "blast chamber") just works over `ssh` + `tmux -CC`.

## 6. Verify the install

Two minutes, catches every step above failing quietly:

```zsh
openshell sandbox exec -n tier1-daily -- mise ls
ssh openshell-tier1-daily.default 'gh api rate_limit'          # expect 200
ssh openshell-tier1-daily.default 'git clone --depth 1 https://github.com/octocat/Hello-World.git /tmp/hw'
```

`mise ls` lists all pinned tools at installed versions; `gh api rate_limit` returns JSON with a `core` block; the clone writes into `/tmp/hw`. If `mise ls` shows `MISSING` for Node specifically, you are missing the `mise_tooling` block (added in `policies/tier1-daily.yaml`) -- an older sandbox created before that addition can be hot-fixed with `policy set` (network rules hot-reload; filesystem rules cannot change).
