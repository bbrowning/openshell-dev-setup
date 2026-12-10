# Tier 1: The Daily Driver

One long-lived sandbox -- `tier1-daily` -- for everything you would have done on your Mac before sandboxing became the default: broad public-dev-surface HTTPS egress (git hosts, registries, cloud APIs, AI endpoints -- the `web_broad` rule), multiple repos, coding assistants in auto-approve mode. Credentials never enter the sandbox: the gateway holds them and injects at its proxy, so agents only ever see placeholder env vars. Tier 0 (the host Mac) keeps the browser, Slack, signing, master keys, and anything prod.

> **Where the line is:** Tier 1 is for work you trust enough to run with internet access and auto-approved agent actions -- but it is still a sandbox. Untrusted repos, sketchy dependencies, and `--dangerously-skip-permissions` belong in [`docs/tier2.md`](tier2.md). Cloud/prod credentials of any kind, kubeconfigs, signing keys, YubiKey material, upstream-org push rights, and org admin live on Tier 0 only, ever.

The whole path is about 15 minutes: **gateway up -> sandbox -> toolchain -> LLM provider -> you're in, running an agent.** GitHub auth is the last step of this page, for when you need it -- public repos already clone over plain https with no credentials, so it is not on the critical path.

## 1. Gateway up

The control plane: it runs your sandboxes and holds your credentials. Before it is healthy, everything below fails in confusing ways.

Do: follow [`gateway/macos-vm/README.md`](../gateway/macos-vm/README.md) (or [`gateway/remote-or-linux/README.md`](../gateway/remote-or-linux/README.md)), then confirm with `openshell status` that the gateway is healthy.

## 2. Create the sandbox

Run from the repo root (the commands name `policies/` and `./guest/` relative paths). This is the moment image + policy freeze: filesystem rules (writable `/sandbox`, Landlock, PTYs) cannot change afterwards -- more disk means a [VM-to-VM migration](lifecycle.md), not a resize.

```zsh
openshell sandbox create --name tier1-daily --detach \
  --policy policies/tier1-daily.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest

# One-time per sandbox lifetime: append the SSH config block.
# The `tier1-` prefix is what your ssh alias and the iTerm2 profile rules key off.
openshell sandbox ssh-config tier1-daily >> ~/.ssh/config
```

Verify: `openshell sandbox list`.

## 3. Toolchain

The base image is an immutable OS baseline; everything fast-moving (runtimes, harnesses) lives in writable `/sandbox`, uploaded here. Registries are already allowlisted in the policy, so `mise install` needs no policy change.

```zsh
openshell sandbox exec -n tier1-daily -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin

# Trailing slashes on single-file destinations (gotcha #15)
openshell sandbox upload tier1-daily ./guest/mise/config.toml /sandbox/.config/mise/
openshell sandbox upload tier1-daily ./guest/dotfiles/.bashrc       /sandbox/
openshell sandbox upload tier1-daily ./guest/dotfiles/.bash_profile /sandbox/
openshell sandbox upload tier1-daily ./guest/dotfiles/.tmux.conf /sandbox/

# Git identity, lifted from this Mac's global gitconfig -- user.name/email only.
# Everything else in a typical Mac gitconfig (signingKey, osxkeychain, insteadOf
# rewrites, proxies) is Tier 0 material and deliberately stays out.
cp guest/dotfiles/.gitconfig.example .gitconfig
git config --file .gitconfig user.name  "$(git config --global user.name)"
git config --file .gitconfig user.email "$(git config --global user.email)"
# --no-git-ignore: .gitconfig is gitignored on purpose (it holds your identity
# and must never be committed), but upload filters ignored files by default.
openshell sandbox upload tier1-daily ./.gitconfig /sandbox/ --no-git-ignore

openshell sandbox exec -n tier1-daily -- /usr/local/bin/mise install
```

If `git config --global user.name` errors, your Mac has no global identity yet: set it once (`git config --global user.name '...'`, same for `user.email`) and rerun those two lines.

Verify: `openshell sandbox exec -n tier1-daily -- mise ls` -- every pinned tool installed, none `MISSING`. (If Node alone is `MISSING`, your sandbox predates the policy's `mise_tooling` block; network rules hot-reload -- see `policies/tier1-daily.yaml`.)

You can clone public repos right now; no credential is involved.

## 4. LLM provider

Your assistant's API key is injected per-request at the gateway proxy; the guest only ever sees a placeholder. The contract (full rationale in [`providers/README.md`](../providers/README.md) section 1): `LLM_API_KEY` is the injected placeholder credential, `LLM_BASE_URL` the endpoint root. The endpoint hostname is company-internal -- it lives in the Mac's Keychain, never in this repo -- so the real profile is generated from the committed template, and `<llm-host>` is its only substitution.

```zsh
# One-time per Mac: the Keychain items (prompted once each; never argv/history)
security add-generic-password -a "$USER" -s openshell-llm-host    -w   # the internal hostname, bare (no https:// prefix)
security add-generic-password -a "$USER" -s openshell-llm-api-key -w   # the API key
security add-generic-password -a "$USER" -s openshell-llm-model   -w   # the model id your endpoint serves

# Generate the real (gitignored) profile, then lint and import (once per gateway)
LLM_HOST="$(security find-generic-password -s openshell-llm-host -w)"
LLM_HOST="${LLM_HOST#*://}"   # tolerate an accidentally stored scheme; every consumer wants a bare host
sed -e "s|<llm-host>|$LLM_HOST|g" providers/llm-selfhosted.profile.yaml \
  > providers/llm-selfhosted.profile.local.yaml
openshell profile lint   -f providers/llm-selfhosted.profile.local.yaml
openshell profile import -f providers/llm-selfhosted.profile.local.yaml

# Create the provider, then attach it (once per gateway / per sandbox)
LLM_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
  openshell provider create --name llm --type llm-selfhosted --credential LLM_API_KEY
openshell sandbox provider attach tier1-daily llm --wait
```

Per sandbox, one guest-side file must still be pushed: `~/.llm.env` carries the internal hostname for anything that takes an endpoint env var (`provider attach` itself delivers only the `LLM_API_KEY` placeholder -- nothing inside the sandbox can reconstruct the host). It is the `.gitconfig` pattern from section 3 again: generated from the Keychain, uploaded, done. Without it, `claude` sends requests to api.anthropic.com with a placeholder key. Harness-specific config files (pi's `models.json`, ...) are built from the contract *inside* the sandbox, each in its harness's own step below.

```zsh
LLM_MODEL="$(security find-generic-password -s openshell-llm-model -w)"
printf 'export LLM_BASE_URL=https://%s\nexport LLM_MODEL=%s\n' \
  "$LLM_HOST" "$LLM_MODEL" > /tmp/.llm.env
openshell sandbox upload tier1-daily /tmp/.llm.env /sandbox/
```

**The one thing that silently fails:** any harness base URL must use the exact `host` from the profile -- otherwise no credential is ever injected (gotcha #8). In practice: `~/.llm.env`, the generated profile, and pi's `models.json` must all derive from the same Keychain item, and pi's config appends `/v1` to that same host.

## 5. Get in, install a harness, run it

The first agent run *is* the install verification -- there is no separate checklist. pi (pi.dev) is the documented first harness: open source, and its config is written from the contract below -- no Mac-side detour, nothing to remember.

```zsh
ssh openshell-tier1-daily.default -t 'tmux -CC new -A -s dev'   # iTerm2 (docs/iterm2.md)
```

Install with the official installer. If the proxy denies the connect on a sandbox running an older policy, re-apply it once from the Mac (`openshell policy set tier1-daily --policy policies/tier1-daily.yaml --wait`; network rules hot-reload, no restart), and do not approve OpenShell's pending suggested rule instead -- one-offs live only in the sandbox and vanish on the next `policy set` (gotcha #12). mise's Node 22 satisfies pi's >= 22.19 requirement -- without it the installer would fetch its own Node from a host that is not:

```zsh
node --version                        # must be >= v22.19
curl -fsSL https://pi.dev/install.sh | sh
```

Verify the contract is live before wiring anything -- an empty variable bakes silently into the config below (`source ~/.bashrc` first if the shell predates the uploads):

```zsh
echo "$LLM_API_KEY"    # openshell:resolve:... placeholder, from provider attach
echo "$LLM_BASE_URL"   # https://<host>, single scheme, from ~/.llm.env
echo "$LLM_MODEL"      # the model id, from ~/.llm.env
curl -s "$LLM_BASE_URL/v1/models" -H "Authorization: Bearer $LLM_API_KEY" | jq -r '.data[].id'
```

Your model list printing means credential injection and egress both work, and it is the source of the model ids below.

Wire pi to the contract: `LLM_BASE_URL` comes from the uploaded `~/.llm.env` (its host equals the profile host, gotcha #8), and the key stays pi's own interpolation of the placeholder. `models.json` is a static catalog -- pi never reads `/v1/models` -- so list the ids you will use, verbatim from the smoke test above; `/model` reloads the file, so adding another id later is a one-line edit:

```zsh
mkdir -p ~/.pi/agent
cat > ~/.pi/agent/models.json <<EOF
{
  "\$schema": "https://pi.dev/schemas/models.schema.json",
  "providers": {
    "selfhosted": {
      "baseUrl": "$LLM_BASE_URL/v1",
      "api": "openai-completions",
      "apiKey": "\$LLM_API_KEY",
      "models": [ { "id": "$LLM_MODEL" } ]
    }
  }
}
EOF
```

Then clone a public repo under `/sandbox/repos/<name>` and launch:

```zsh
git -C /sandbox/repos clone https://github.com/<you>/<repo>.git
cd /sandbox/repos/<repo>
pi --model selfhosted/$LLM_MODEL
```

If the agent runs and egress works, every step above succeeded. `claude` needs no in-shell setup: the uploaded `.bashrc` already exports `ANTHROPIC_API_KEY`/`ANTHROPIC_BASE_URL` from the contract, so `curl -fsSL https://claude.ai/install.sh | sh` and run it. Other harnesses install the same way with their official scripts (`chatgpt.com/codex/install.sh`, `opencode.ai/install`) -- their endpoint config varies, but gotcha #8 and the provider profile's `binaries` globs apply to all of them ([`providers/README.md`](../providers/README.md) section 3).

Day to day:

```zsh
# Pause / resume (sync first: the stop-time flush is best-effort, ~3s)
openshell sandbox exec -n tier1-daily -- sync
openshell sandbox stop tier1-daily
openshell sandbox start tier1-daily
```

- Auto-approve is appropriate here: the blast radius is your forks, the open internet, and spend on your LLM key -- none of it Tier 0 material.
- Keep repos in `/sandbox/repos/<name>`; this is one catch-all environment, not per-repo. Work that needs separation goes to Tier 2.
- Long-running agents: leave them in tmux; sessions survive Mac sleep and stop/start ([`docs/lifecycle.md`](lifecycle.md)).
- The alias starts with `tier1-`, so iTerm2 Automatic Profile Switching (trusted-yellow) just works ([`docs/iterm2.md`](iterm2.md)).

## 6. GitHub, when you need it

Without this step you have: unauthenticated clone/fetch of public repos, and `gh` at anonymous rate limits. Attaching a provider adds: private-repo access via your fork-scoped PAT, authenticated `gh`, and real rate limits. `git push` stays denied everywhere until you opt in per fork -- nothing is broken.

Make the PAT per [`providers/README.md`](../providers/README.md) section 2a (fine-grained, *only your forks*, Contents + Pull requests read/write, Workflows off, 30-90 day expiry), then:

```zsh
security add-generic-password -a "$USER" -s openshell-github -w   # prompted for the token once
openshell profile lint   -f providers/github.profile.yaml
openshell profile import -f providers/github.profile.yaml --global
GITHUB_TOKEN="$(security find-generic-password -s openshell-github -w)" \
  openshell provider create --name github --type github --credential GITHUB_TOKEN
openshell sandbox provider attach tier1-daily github --wait
```

Verify: `ssh openshell-tier1-daily.default 'gh api rate_limit'` -- the `core` block shows `limit: 5000` (60 means no credential was injected; the usual cause is your `gh` path not matching the profile's `binaries` globs -- gotcha #11).

Profile details -- why the mise `binaries` globs matter, GraphQL, what to do if a stock `github` profile is already imported on the gateway -- live in [`providers/README.md`](../providers/README.md) section 2. When you want push: merge `policies/network-snippets/github-push.yaml.example` per fork (`git-receive-pack` scoped to one repo) following the same section.
