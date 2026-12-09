# Tier 1: The Daily Driver

One long-lived sandbox — `tier1-daily` — for everything you would have done on your Mac before sandboxing became the default. Broad public-dev-surface HTTPS egress (git hosts, package registries, cloud APIs, AI endpoints, docs -- see the `web_broad` rule), multiple repos, coding assistants in auto-approve mode, fork-scoped push access, your self-hosted LLM endpoint. Tier 0 (the host Mac) keeps the browser, Slack, signing, master keys, and anything prod.

> Where the line is: Tier 1 is for work you trust enough to run with internet access and auto-approved agent actions — but it is still a sandbox. Untrusted repos, sketchy dependencies, and `--dangerously-skip-permissions` belong in [`docs/tier2.md`](tier2.md). Cloud consoles, prod credentials, release signing, and org admin live on Tier 0 only.

## What Tier 1 gives you

| Property | Setting |
| --- | --- |
| Egress | Broad recursive-wildcard allowlist over the public dev surface on port 443 (`protocol: rest`, `access: full`, every binary); universal `**` hosts are rejected by the linter (`policies/tier1-daily.yaml`) |
| Credentials | Self-hosted LLM provider + fine-grained fork-scoped GitHub PAT (push to your forks only) |
| Persistence | One persistent sandbox; repos under `/sandbox/repos/`; overlay survives stop/start |
| Agent mode | Auto-approve / relaxed — agents commit, push to your forks, open draft PRs |
| Host access | None — no bind mounts, no SSH agent forwarding; edit via TRAMP/`ssh`, harvest via push |

## 1. One-time gateway and provider setup

1. Gateway: follow [`gateway/macos-vm/README.md`](../gateway/macos-vm/README.md) (or remote-or-linux). Confirm `openshell status` is healthy.
2. GitHub token for Tier 1 (fine-grained PAT, per [`providers/README.md`](../providers/README.md) section 2a): repo access = *Only select repositories* → your forks only; `Contents: Read and write`, `Pull requests: Read and write`; **Workflows off**; 30–90 day expiry.
3. Lint and import this repo's copy of the `github` profile, then create and attach the provider and enable push per repo. Import this copy, not the upstream `--url` profile -- the upstream `binaries` never match mise-installed `gh` on this image (`/sandbox/.local/share/mise/installs/gh/**/bin/gh`), which silently denies GraphQL (many `gh` commands) even though REST works:
   ```zsh
   openshell profile lint   -f providers/github.profile.yaml.example
   openshell profile import -f providers/github.profile.yaml.example --global
   openshell provider create --name github --type github --credential GITHUB_TOKEN
   openshell sandbox provider attach tier1-daily github --wait

   # Per repo you want push to: copy your live base policy, merge the snippet, reload
   openshell policy get tier1-daily --base > policies/tier1-daily.local.yaml
   # ...merge policies/network-snippets/github-push.yaml.example (replace <org>/<repo>)...
   openshell policy lint policies/tier1-daily.local.yaml
   openshell policy set tier1-daily --policy policies/tier1-daily.local.yaml --wait
   ```
   If this gateway already imported the stock profile, `profile import` is create-only -- see providers/README.md section 2 for the `profile export` / `profile update` path.

   Clone/fetch works through the provider layer; REST works everywhere over HTTPS (the `web_broad` rule grants full REST on `**.github.com` to every binary -- the profile's read-only REST rules do not narrow Tier 1, so your fork-scoped PAT is the write boundary). GraphQL goes through the profile's read-only rules, which is why `gh` needs the mise `binaries` entry above. The snippet is only for push (`git-receive-pack`); its repo-scoped REST rules are redundant on Tier 1. Keep `policies/tier1-daily.local.yaml` out of git (it's gitignored via `*.local.yaml`).
4. Self-hosted LLM provider (per [`providers/README.md`](../providers/README.md) section 1): copy `providers/llm-selfhosted.profile.yaml.example` → `llm-selfhosted.profile.local.yaml`, edit `endpoints[].host` and `binaries`, lint, import, create, attach:
   ```zsh
   openshell provider create --name llm --type llm-selfhosted --credential CUSTOM_API_KEY
   openshell sandbox provider attach tier1-daily llm --wait
   ```
   Your harness's base URL (e.g. `OPENAI_BASE_URL`) must use the exact `host` from the profile, or no credential is injected (gotcha #8).

## 2. Create the sandbox

```zsh
openshell sandbox create --name tier1-daily --detach \
  --policy policies/tier1-daily.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest

# One-time per sandbox lifetime: append the SSH config block (alias openshell-tier1-daily.default)
openshell sandbox ssh-config tier1-daily >> ~/.ssh/config
```

Filesystem rules (writable paths, Landlock, PTYs) are frozen at this moment — the image and policy are the only chance to change them; getting more space means a [VM-to-VM migration](lifecycle.md), not an in-place resize.

## 3. Upload userland config and install the toolchain

```zsh
openshell sandbox exec -n tier1-daily -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin

# Trailing slashes on single-file destinations (gotcha #15)
openshell sandbox upload tier1-daily ./guest/mise/config.toml /sandbox/.config/mise/
openshell sandbox upload tier1-daily ./guest/dotfiles/.zshrc    /sandbox/
openshell sandbox upload tier1-daily ./guest/dotfiles/.tmux.conf /sandbox/

# Package registries are already on the allowlist in tier1-daily.yaml -- no policy merge needed
openshell sandbox exec -n tier1-daily -- /usr/local/bin/mise install
```

`guest/mise/config.toml` pins Node 22, Python 3.13, `uv`, Go, Rust, `gh`, `yq`, `ast-grep`, and `npm:@anthropic-ai/claude-code`. Verify with `openshell sandbox exec -n tier1-daily -- mise ls`. Re-run `mise install` after pulling changes to the manifest; `mise upgrade` works the same way, but see gotcha #11 for path-pinned network rules (the Tier 1 broad rule is immune; repo-scoped push rules are not).

`.gitconfig.example` holds placeholders — copy it, fill in your identity, upload the filled copy:

```zsh
cp guest/dotfiles/.gitconfig.example .gitconfig   # then edit
openshell sandbox upload tier1-daily ./.gitconfig /sandbox/
```

## 4. Day to day

```zsh
ssh openshell-tier1-daily.default -t 'tmux -CC new -A -s dev'   # iTerm2 (see docs/iterm2.md)

# Pause / resume (overlay.ext4 restarts with the sandbox; stopped sandboxes stay stopped)
openshell sandbox exec -n tier1-daily -- sync                   # flush first (stop flush is ~3s)
openshell sandbox stop tier1-daily
openshell sandbox start tier1-daily
```

Layout inside: keep repos in `/sandbox/repos/<name>`. This is one catch-all environment — do not shard it per repo; use Tier 2 sandboxes for the work that needs separation.

Agent ergonomics:

- Auto-approve is appropriate here. The blast radius is (a) your forks, (b) anything on the open internet, (c) the spend on your LLM key. None of those are Tier 0 material.
- Agents that commit and push go through the fork-scoped PAT + per-repo push snippet. An agent cannot push anywhere else even if it tries — the proxy, not the agent, holds the token.
- Long-running agents: leave them in tmux; detaches/reattaches survive Mac sleep (see [`docs/lifecycle.md`](lifecycle.md)).

## 5. What never goes in Tier 1

- Cloud/prod credentials of any kind (AWS/GCP/Azure keys, kubeconfigs, `~/.config/openshell` itself, prod DB URLs).
- Upstream-org push rights — only your forks.
- Signing keys (GPG/SSH release signing), YubiKey material — Tier 0 only.
- Untrusted third-party code you haven't reviewed — make a `tier2-<slug>` instead ([`docs/tier2.md`](tier2.md)).

## 6. iTerm2 profile switching

Name starts with `tier1-`, so the [`docs/iterm2.md`](iterm2.md) Automatic Profile Switching rule (`tier1-*` → yellow-ish "trusted" profile, `tier2-*` → red-ish "blast chamber") just works over `ssh` + `tmux -CC`.
