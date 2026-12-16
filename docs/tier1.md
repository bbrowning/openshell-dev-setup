# Tier 1: Legacy Manual Reference

Tier1 is a trust class, not a singleton. This legacy reference describes a hand-created `tier1` sandbox for everything you would have done on your Mac before sandboxing became the default: broad public-dev-surface HTTPS egress, multiple repos, and coding assistants in auto-approve mode. Credentials never enter the sandbox: the gateway holds them and injects at its proxy, so agents only ever see placeholder env vars.

New managed sandboxes use the named model in [`ods.md`](ods.md); migration is documented in [`tier1-migration.md`](tier1-migration.md). This page remains useful for its provider and guest-file details, but its fixed `tier1` physical name is an example, not an ownership rule.

> **Where the line is:** Tier 1 is for work you trust enough to run with internet access and auto-approved agent actions -- but it is still a sandbox. Untrusted repos, sketchy dependencies, and `--dangerously-skip-permissions` belong in Tier 2 (`docs/tier2.md`) -- whose runbook is a draft, never executed end-to-end. Until Tier 2 is proven, they stay out of `tier1` too (it has internet egress). Cloud/prod credentials of any kind, kubeconfigs, signing keys, YubiKey material, upstream-org push rights, and org admin live on Tier 0 only, ever.

The whole path is about 15 minutes: **gateway up -> sandbox -> toolchain -> LLM provider -> you're in, running an agent.** GitHub auth is the last step of this page, for when you need it -- public repos already clone over plain https with no credentials, so it is not on the critical path.

## 1. Gateway up

The control plane: it runs your sandboxes and holds your credentials. Before it is healthy, everything below fails in confusing ways.

Do: follow [`gateway/macos-vm/README.md`](../gateway/macos-vm/README.md) (or [`gateway/remote-or-linux/README.md`](../gateway/remote-or-linux/README.md)), then confirm with `openshell status` that the gateway is healthy.

## 2. Create the sandbox

Run from the repo root (the commands name `policies/` and `./guest/` relative paths). This is the moment image + policy freeze: filesystem rules (writable `/sandbox`, Landlock, PTYs) cannot change afterwards -- more disk means a [sandbox replacement](lifecycle.md), not a resize.

```zsh
openshell sandbox create --name tier1 --detach \
  --policy policies/tier1.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base:latest

# One-time per sandbox lifetime: append the SSH config block.
# The `tier1` prefix is what your ssh alias (openshell-tier1.default) and the
# iTerm2 profile rules (`tier1*`, docs/iterm2.md) key off -- keep new Tier 1
# sandboxes prefixed with it.
openshell sandbox ssh-config tier1 >> ~/.ssh/config
```

Verify: `openshell sandbox list`.

## 3. Toolchain

The base image is an immutable OS baseline; everything fast-moving (runtimes, harnesses) lives in writable `/sandbox`, uploaded here. Registries are already allowlisted in the policy, so `mise install` needs no policy change.

```zsh
openshell sandbox exec -n tier1 -- mkdir -p /sandbox/.config/mise /sandbox/.local/bin

# Trailing slashes on single-file destinations (gotcha #15)
openshell sandbox upload tier1 ./guest/mise/config.toml /sandbox/.config/mise/
openshell sandbox upload tier1 ./guest/dotfiles/.bashrc       /sandbox/
openshell sandbox upload tier1 ./guest/dotfiles/.bash_profile /sandbox/
openshell sandbox upload tier1 ./guest/dotfiles/.tmux.conf /sandbox/
# The LLM scrub proxy (docs/gotchas.md #23): started idempotently by the
# .bashrc above; harnesses point at http://127.0.0.1:8787, never at
# $LLM_BASE_URL directly (providers/README.md section 3).
openshell sandbox upload tier1 ./guest/llm-scrubd.py /sandbox/.local/bin/

# Git identity, lifted from this Mac's global gitconfig -- user.name/email only.
# Everything else in a typical Mac gitconfig (signingKey, osxkeychain, insteadOf
# rewrites, proxies) is Tier 0 material and deliberately stays out.
cp guest/dotfiles/.gitconfig.example .gitconfig
git config --file .gitconfig user.name  "$(git config --global user.name)"
git config --file .gitconfig user.email "$(git config --global user.email)"
# --no-git-ignore: .gitconfig is gitignored on purpose (it holds your identity
# and must never be committed), but upload filters ignored files by default.
openshell sandbox upload tier1 ./.gitconfig /sandbox/ --no-git-ignore

openshell sandbox exec -n tier1 -- /usr/local/bin/mise install
```

If `git config --global user.name` errors, your Mac has no global identity yet: set it once (`git config --global user.name '...'`, same for `user.email`) and rerun those two lines.

Verify: `openshell sandbox exec -n tier1 -- mise ls` -- every pinned tool installed, none `MISSING`. (If Node alone is `MISSING`, your sandbox predates the policy's `mise_tooling` block; network rules hot-reload -- see `policies/tier1.yaml`.)

If any fetch -- `mise install` or later, inside an agent or not -- fails instantly with `Could not connect to <host>`, suspect the egress policy before the network (gotcha #22): denials fast-fail as plain connection refusals with no mention of policy, and the host name shows in `openshell logs tier1 --source sandbox`. Add a rule for a host you trust via `policy set` (gotcha #12).

You can clone public repos right now; no credential is involved.

## 4. LLM provider

Your assistant's API key is injected per-request at the gateway proxy; the guest only ever sees a placeholder. The contract is exactly two values (normative statement: [`providers/README.md`](../providers/README.md) section 1): `LLM_API_KEY`, the injected placeholder credential, and `LLM_BASE_URL`, the endpoint root. The endpoint hostname is company-internal, so it must never be committed -- but it is not a secret: it is a plain environment variable on the Mac, no Keychain ceremony. Model ids are not part of the contract at all; you discover them in-guest (section 5) and type them into whichever harness you run. The secret ships under two placements -- Bearer in `Authorization` for OpenAI-wire clients (`llm`), x-api-key for Anthropic-wire clients (`llm-anthropic`; the gateway's `/v1/messages` route reads x-api-key only) -- so this section creates two providers from two committed templates.

```zsh
# One-time per Mac: the single secret (prompted once; never argv/history)
security add-generic-password -a "$USER" -s openshell-llm-api-key -w

# One-time per Mac, in ~/.zshrc: the endpoint host, bare (no https:// prefix)
export OPENSHELL_LLM_HOST=<llm-host>
```

Generate the real (gitignored) profiles from the committed templates, then lint and import them (once per gateway):

```zsh
sed -e "s|<llm-host>|$OPENSHELL_LLM_HOST|g" providers/llm-selfhosted.profile.yaml \
  > providers/llm-selfhosted.profile.local.yaml
sed -e "s|<llm-host>|$OPENSHELL_LLM_HOST|g" providers/llm-selfhosted-anthropic.profile.yaml \
  > providers/llm-selfhosted-anthropic.profile.local.yaml
openshell profile lint   -f providers/llm-selfhosted.profile.local.yaml
openshell profile import -f providers/llm-selfhosted.profile.local.yaml
openshell profile lint   -f providers/llm-selfhosted-anthropic.profile.local.yaml
openshell profile import -f providers/llm-selfhosted-anthropic.profile.local.yaml

# Create the two providers (same keychain key, two placements), then attach
# them (once per gateway / per sandbox)
LLM_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
  openshell provider create --name llm --type llm-selfhosted --credential LLM_API_KEY
ANTHROPIC_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
  openshell provider create --name llm-anthropic --type llm-selfhosted-anthropic --credential ANTHROPIC_API_KEY
openshell sandbox provider attach tier1 llm --wait
openshell sandbox provider attach tier1 llm-anthropic --wait
```

Per sandbox, one guest-side file must still be pushed: `~/.llm.env` carries the endpoint root (`provider attach` delivers only the `LLM_API_KEY` placeholder -- nothing inside the sandbox can reconstruct the host). It is the `.gitconfig` pattern from section 3 again: generated on the Mac, uploaded, done -- and yours to extend, since personal harness env exports ride it too (the shipped `.bashrc` stays generic).

```zsh
printf 'export LLM_BASE_URL=https://%s\n' "$OPENSHELL_LLM_HOST" > /tmp/.llm.env
openshell sandbox upload tier1 /tmp/.llm.env /sandbox/
```

**The one thing that silently fails:** the endpoint host must be consistent where it is actually used. Harnesses never use it directly -- they point at the scrub proxy on loopback (section 5, gotcha #23), and the proxy's upstream is the `LLM_BASE_URL` from `~/.llm.env`. The profile and `~/.llm.env` are both generated from the single `$OPENSHELL_LLM_HOST` value, so they agree by construction (gotcha #8); the failure mode left is hand-typing the host somewhere, or hand-pointing a harness straight at `$LLM_BASE_URL` instead of the proxy.

## 5. Get in, install a harness, run it

The first agent run *is* the install verification -- there is no separate checklist. The boundary: this repo delivers the contract (placeholders + endpoint root) and the smoke test; wiring a specific harness is yours, per that harness's own docs (pointers in [`providers/README.md`](../providers/README.md) section 3). Claude Code is the documented path -- install is one command, and its key already arrived from provider attach, so launching means one env var.

```zsh
ssh openshell-tier1.default -t 'tmux -CC new -A -s dev'   # iTerm2 (docs/iterm2.md)
```

Verify the contract is live before launching anything -- an empty variable fails silently at request time (`source ~/.bashrc` first if the shell predates the uploads):

```zsh
echo "$LLM_API_KEY"         # inert placeholder (never a real key), Authorization placement, from provider attach
echo "$ANTHROPIC_API_KEY"   # inert placeholder (never a real key), x-api-key placement, from provider attach
echo "$LLM_BASE_URL"        # https://<host>, single scheme, from ~/.llm.env
curl -s "$LLM_BASE_URL/v1/models" -H "Authorization: Bearer $LLM_API_KEY" | jq -r '.data[].id'
# Model listings can be ungated, so this is the real injection proof (use an
# id from the listing above):
curl -s "$LLM_BASE_URL/v1/chat/completions" \
  -H "Authorization: Bearer $LLM_API_KEY" -H "content-type: application/json" \
  -d '{"model":"<id>","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}' | jq -r '.choices[0].message.content'

# And the scrub proxy is up and forwarding (docs/gotchas.md #23) -- the
# .bashrc you sourced starts it; same listing must come back over loopback:
curl -s http://127.0.0.1:8787/v1/models -H "Authorization: Bearer $LLM_API_KEY" | jq -r '.data[].id'
```

A completion coming back means credential injection and egress both work -- and the listing above is the source of the model ids you type into the harness. Install Claude Code with its official installer (if the proxy denies the fetch on a sandbox running an older policy, re-apply it once from the Mac -- `openshell policy set tier1 --policy policies/tier1.yaml --wait`; network rules hot-reload, no restart -- and do not approve OpenShell's pending suggested rule instead; one-offs live only in the sandbox and vanish on the next `policy set`, gotcha #12):

```zsh
curl -fsSL https://claude.ai/install.sh | sh
```

Launch with the base URL only -- pointed at the in-guest scrub proxy, `http://127.0.0.1:8787` (its upstream is `$LLM_BASE_URL`, whose host matches the profile by construction, gotcha #8; the proxy's body scrub is why sessions survive reading placeholder-shaped strings, docs/gotchas.md #23). Claude Code's `ANTHROPIC_API_KEY` arrives from `provider attach` of `llm-anthropic` already carrying the x-api-key placement. Do not alias `$LLM_API_KEY` into `ANTHROPIC_API_KEY`: that presents the Authorization placement's placeholder in x-api-key and the proxy fails closed with `credential_placement_mismatch`:

```zsh
ANTHROPIC_BASE_URL="http://127.0.0.1:8787" claude
```

Model choice stays with the harness -- `claude --model <id>` or its in-app picker, using the ids the smoke test printed; nothing upstream pins a single model, so swapping between your served ids is a launch-time decision.

Then clone a public repo under `/sandbox/repos/<name>` and run claude from inside it:

```zsh
git -C /sandbox/repos clone https://github.com/<you>/<repo>.git
cd /sandbox/repos/<repo>
```

If the agent runs and egress works, every step above succeeded. Other harnesses install the same way with their official scripts (`pi.dev/install.sh`, `chatgpt.com/codex/install.sh`, `opencode.ai/install`) and take the same contract values -- pointed at the scrub proxy on loopback, with wiring pointers in [`providers/README.md`](../providers/README.md) section 3; gotcha #8, gotcha #23, and the profile's `binaries` globs apply to all of them.

Day to day:

```zsh
# Pause / resume (sync first: the stop-time flush is best-effort, ~3s)
openshell sandbox exec -n tier1 -- sync
openshell sandbox stop tier1
openshell sandbox start tier1
```

- Auto-approve is appropriate here: the blast radius is your forks, the open internet, and spend on your LLM key -- none of it Tier 0 material.
- Keep repos in `/sandbox/repos/<name>`; this is one catch-all environment, not per-repo. Work that needs separation goes to Tier 2.
- Long-running agents: leave them in tmux; sessions survive Mac sleep and stop/start ([`docs/lifecycle.md`](lifecycle.md)).
- The kernel hostname is `tier1` (set from the sandbox name), so the iTerm2 `tier1*` profile rule (trusted-yellow) just works ([`docs/iterm2.md`](iterm2.md)).

## 6. GitHub, when you need it

Without this step you have: unauthenticated clone/fetch of public repos, and `gh` at anonymous rate limits. Attaching a provider adds: private-repo access via your fork-scoped PAT, authenticated `gh`, and real rate limits. `git push` stays denied everywhere until you opt in with one account-scoped policy merge (end of this section) -- nothing is broken.

Make the PAT per [`providers/README.md`](../providers/README.md) section 2a (fine-grained, *only your forks*, Contents + Pull requests read/write, Workflows off, 30-90 day expiry), then:

```zsh
security add-generic-password -a "$USER" -s openshell-github -w   # prompted for the token once
openshell profile lint   -f providers/github.profile.yaml
openshell profile import -f providers/github.profile.yaml --global
GITHUB_TOKEN="$(security find-generic-password -s openshell-github -w)" \
  openshell provider create --name github --type github --credential GITHUB_TOKEN
openshell sandbox provider attach tier1 github --wait
```

Verify: `ssh openshell-tier1.default 'gh api rate_limit'` -- the `core` block shows `limit: 5000` (60 means no credential was injected; the usual cause is your `gh` path not matching the profile's `binaries` globs -- gotcha #11).

Profile details -- why the mise `binaries` globs matter, GraphQL, what to do if a stock `github` profile is already imported on the gateway -- live in [`providers/README.md`](../providers/README.md) section 2.

When you want push: once per sandbox lifetime, merge `policies/network-snippets/github-push-account.yaml.example` (replace `<user>`; `git-receive-pack` allowed only to repos directly under your GitHub account) following the same section. Which forks actually accept a push is then the PAT's per-repo decision: check the repo into the token's repository list on GitHub -- required anyway for authenticated `gh` on it. Create the fork itself outside the sandbox; `gh repo fork` posts to the upstream owner's API paths, which the account scope deliberately excludes. For a sandbox that must push narrower than your account, the single-repo alternative lives in the same section.

## 7. Before retiring the Apple/container microvm

The Mac-side Apple/container microvm that previously hosted all coding-agent sessions stays frozen as a fallback while Tier 1 proves itself. Don't polish it further, and don't delete it either -- not until every item below has held, with real work, in `tier1`. Migrating state when the time comes is the `/sandbox` SSH stream in [`docs/lifecycle.md`](lifecycle.md).

The field-test checklist -- all four, no substitutes:

1. **One full ship cycle, zero interventions.** Clone a real project to `/sandbox/repos/<name>`, build, test, push to your fork (the one-time account-push snippet merge from section 6 is expected; that's a runbook step, not an intervention), open the PR, and land it -- all from inside the sandbox.
2. **A heavyweight build fits.** A full `cargo build` + `cargo test` of an openshell-scale Rust workspace completes inside the sandbox's disk and RAM budget. If toolchain installs or target artifacts blow a quota, that's a recreate-with-larger-limits finding, not a tuning knob -- surface it before migration, not after.
3. **One week of benign denials only.** Network denials naming hosts you trust (hot-reload the policy via `policy set` from the Mac) are expected; filesystem/Landlock-section discoveries are not, because those sections are immutable after creation and force a sandbox recreate. Accumulate that class of finding deliberately so you pay for one planned recreate, not one per month.
4. **Per-fork push ceremony stays one PAT checkbox.** The account-scoped push snippet is merged once per sandbox lifetime (section 6); after that, a new fork costs exactly one checkbox in the PAT's repository list on GitHub -- required anyway for authenticated `gh` on the new repo. If push ever needs any further ceremony than that, revisit before retiring anything.

Not a blocker: WebSearch never works behind the self-hosted gateway (a server-side tool the gateway does not implement -- every environment, the microvm included, has the same hole). Plan sessions around it; solving it is a gateway question, not a Tier 1 one.
