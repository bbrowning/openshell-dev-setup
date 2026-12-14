# Providers & Proxy Credential Injection

OpenShell injects real credentials at the host supervisor proxy so API keys and PATs never exist on disk or in RAM inside a sandbox. Inside the guest, environment variables only contain inert placeholder values injected by `provider attach`, never real credentials. Never spell a placeholder's literal form out in any file: the supervisor proxy refuses to forward an LLM request whose body carries a placeholder-shaped string, so an in-sandbox agent cannot read such a file -- its own next request becomes unforwardable. The in-guest scrub proxy (section 3) neutralizes exactly those body spans at the wire, but the rule stands regardless: it is a backstop against poison, not a license to write the literal forms -- the repo may go public, and any file that ships into a sandbox gets replayed by whatever agent reads it.

The supervisor automatically injects `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO` pointing at its ephemeral CA bundle -- do not bake a static CA into your base image.

Gateways carry **no built-in profiles**. Import each profile once per gateway before creating a provider of that type.

## 1. Custom Self-Hosted LLM Endpoint

This section is the normative statement of the contract. It is exactly two values:

* **`LLM_API_KEY`** -- the credential, and the only secret. The real key never enters a sandbox: the guest sees only the inert placeholder that `provider attach` injects, and the gateway proxy stamps the real key on the wire. It lives in one macOS Keychain item.
* **`LLM_BASE_URL`** -- the endpoint root (`https://<llm-host>`). It must carry the exact `host` from the profiles (gotcha #8) or no credential is injected on the connection that uses it -- and the only connection that uses it is the in-guest scrub proxy (section 3); harnesses point at the proxy on loopback. The hostname is company-internal (the repo may go public), but it is not a secret: it is a plain environment variable on the Mac, no Keychain ceremony.

Model ids are **not** part of the contract. They are discovered in-guest (`curl $LLM_BASE_URL/v1/models`) and typed into whichever harness you run; nothing on the Mac needs to know them.

**One secret, two placements.** The wire-protocol client families send the credential in different headers: OpenAI clients `Authorization: Bearer`, Anthropic clients `x-api-key` -- and the gateway's Anthropic route (`/v1/messages`) reads x-api-key only (it answers `www-authenticate: ApiKey` and 401s Bearer). OpenShell binds *one* placement per credential env key (presenting a placeholder in an unauthorized location fails closed with `credential_placement_mismatch`), so the same keychain key ships as two sibling profiles: `llm-selfhosted` (placeholder `LLM_API_KEY`, stamped into `Authorization`) and `llm-selfhosted-anthropic` (placeholder `ANTHROPIC_API_KEY`, stamped into `x-api-key`). Attached together, their placements compose per request.

Both committed templates substitute only `<llm-host>`. Setup:

1. One-time per Mac: store the API key in the Keychain (prompted once; never argv/history) and put the host -- bare, no scheme -- in `~/.zshrc`:
   ```zsh
   security add-generic-password -a "$USER" -s openshell-llm-api-key -w
   export OPENSHELL_LLM_HOST=<llm-host>          # once, in ~/.zshrc
   ```
2. Generate the real (gitignored) profiles from the two templates, then lint and import them (once per gateway):
   ```zsh
   sed -e "s|<llm-host>|$OPENSHELL_LLM_HOST|g" providers/llm-selfhosted.profile.yaml \
     > providers/llm-selfhosted.profile.local.yaml
   sed -e "s|<llm-host>|$OPENSHELL_LLM_HOST|g" providers/llm-selfhosted-anthropic.profile.yaml \
     > providers/llm-selfhosted-anthropic.profile.local.yaml
   openshell profile lint   -f providers/llm-selfhosted.profile.local.yaml
   openshell profile import -f providers/llm-selfhosted.profile.local.yaml
   openshell profile lint   -f providers/llm-selfhosted-anthropic.profile.local.yaml
   openshell profile import -f providers/llm-selfhosted-anthropic.profile.local.yaml
   ```
3. Create the two providers and attach them. There is no interactive prompt -- `--credential KEY` reads the value from the local environment (`KEY` unset or empty is an error), and `--credential KEY=VALUE` puts the literal value on your command line, where the shell records it in history and `ps` can see it. The keychain solves both (`security` prompts for input; nothing enters argv or history). The same keychain key backs both providers:
   ```zsh
   LLM_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
     openshell provider create --name llm --type llm-selfhosted --credential LLM_API_KEY
   ANTHROPIC_API_KEY="$(security find-generic-password -s openshell-llm-api-key -w)" \
     openshell provider create --name llm-anthropic --type llm-selfhosted-anthropic --credential ANTHROPIC_API_KEY
   openshell sandbox provider attach <sandbox> llm --wait
   openshell sandbox provider attach <sandbox> llm-anthropic --wait
   ```
4. Per sandbox: push `~/.llm.env`. `provider attach` delivers only the placeholders, so the endpoint root rides this uploaded file; the guest's `.bashrc` sources it. Generated, gitignored, and yours to extend -- personal harness env exports ride it too, which keeps the shipped dotfiles generic:
   ```zsh
   printf 'export LLM_BASE_URL=https://%s\n' "$OPENSHELL_LLM_HOST" > /tmp/.llm.env
   openshell sandbox upload <sandbox> /tmp/.llm.env /sandbox/
   ```

> **Gotcha:** Keep the endpoint host consistent everywhere it appears directly: the `host` in the imported profiles and the `LLM_BASE_URL` baked into `~/.llm.env` must both be `$OPENSHELL_LLM_HOST` (the generation commands make them agree by construction). Harnesses never talk to that host directly anymore -- they point at the in-guest scrub proxy (section 3), whose upstream *is* the exported `LLM_BASE_URL`, so the exact-host rule (gotcha #8) is satisfied once, centrally. If you ever hand-point a tool straight at `$LLM_BASE_URL` instead, the exact-host rule applies to that connection directly.

## 2. GitHub PAT (Clone / Fetch / Optional Repo-Scoped Push)

1. Lint and import this repo's copy of the `github` profile (one-time per gateway), create and attach the provider:
   ```zsh
   openshell profile lint   -f providers/github.profile.yaml
   openshell profile import -f providers/github.profile.yaml --global
   security add-generic-password -a "$USER" -s openshell-github -w   # prompted once; never in argv/history
   GITHUB_TOKEN="$(security find-generic-password -s openshell-github -w)" \
     openshell provider create --name github --type github --credential GITHUB_TOKEN
   openshell sandbox provider attach <sandbox> github --wait
   ```
   The CLI has no prompt -- `--credential KEY` reads the value from the local environment (unset is an error); `--credential KEY=VALUE` lands it in your shell history and `ps`. The keychain satisfies both the prompt constraint and the secrecy one: `security` reads the value interactively on write, and `find-generic-password -w` only prints it inside command substitution.

   One asymmetry, called out because someone will ask: the `github` profile imports with `--global` (visible to every workspace on the gateway), the LLM profiles in section 1 import without it (your current workspace -- which is all this repo's `*.default` flow needs). Both work as written; keep whichever convention you choose consistent if you ever run multiple workspaces.
   The upstream example (`providers/github.yaml` in the openshell repo) names Debian/Alpine paths (`/usr/bin/gh`, ...) and its header says to copy and edit rather than import unchanged. This repo's copy keeps those paths and adds the mise glob for `gh` -- `/sandbox/.local/share/mise/installs/gh/**/bin/gh` -- because the base image installs `gh` via mise (gotcha #11). Note mise's `aqua` backend keeps the upstream tarball layout, so the binary is `.../installs/gh/<version>/gh_<version>_linux_<arch>/bin/gh`, not `.../<version>/bin/gh`. Verify with `mise which gh` inside a sandbox; if your tools land elsewhere, edit the `binaries` list before importing.

   Import is create-only: if the stock `github` profile is already imported on this gateway, don't import this copy. Export the stock profile, fix `binaries`, and re-submit instead (running providers pick up the change on their next config sync):
   ```zsh
   openshell profile export github -o yaml --global > github-profile.local.yaml
   # edit binaries: keep /usr/bin/git and /usr/local/bin/git, add /sandbox/.local/share/mise/installs/gh/**/bin/gh
   openshell profile update github -f github-profile.local.yaml --global
   ```
   Note the read-only REST rules do not constrain Tier 1: `web_broad` in `policies/tier1.yaml` grants full REST on `**.github.com` to every binary, so the fork-scoped PAT's own scope is the write boundary there. The profile's rules do gate Tier 2 (default-deny base) and GraphQL everywhere (`web_broad` is `protocol: rest` and cannot authorize `/graphql`).
2. Out of the box, this allows `git clone` and `git fetch` over HTTPS while blocking `git push` (`git-receive-pack`).
3. To allow push (Tier 1 only), merge a push snippet into a copy of the sandbox's current base policy. Two scopes, one merge flow:
   * `policies/network-snippets/github-push-account.yaml.example` -- every repo directly under one GitHub account (replace `<user>`). The Tier 1 daily-driver default: merged **once per sandbox lifetime**. Afterwards the network layer is never touched per fork -- the fork-scoped PAT's repository list decides per repo which forks actually accept a push, and checking a new repo into that list is required anyway for authenticated `gh` on it. `gh repo fork` posts to the upstream owner's API paths (outside the account scope by design): create forks from the Mac or the web, then check them into the token list.
   * `policies/network-snippets/github-push.yaml.example` -- exactly one `<org>/<repo>`, when a sandbox should push narrower than an account.
   ```zsh
   # policy set replaces the COMPLETE base policy -- start from the live one
   openshell policy get <sandbox> --base > policies/tier1.local.yaml
   # ...merge the chosen snippet into its network_policies section...
   openshell policy lint policies/tier1.local.yaml        # offline check
   openshell policy set <sandbox> --policy policies/tier1.local.yaml --wait
   ```
   `--wait` blocks until the sandbox applies the new revision. Network policy changes hot-reload without recreating the sandbox; keep the filesystem, Landlock, and process sections unchanged or the update is rejected.

## 2a. GitHub PAT for Tier 1 (fork-scoped, push to your forks)

Same flow as section 2 with a Tier 1-appropriate fine-grained PAT (GitHub Settings -> Developer settings -> Fine-grained tokens):

* **Repository access:** *Only select repositories* -> pick **only your personal forks**.
* **Permissions:** `Contents: Read and write`, `Pull requests: Read and write`.
* **Explicitly OFF:** `Workflows` (blocks `.github/workflows/` tampering), `Administration`, and any org-level permissions.
* **Expiration:** 30-90 days. Pass via `GITHUB_TOKEN`; never `gh auth login` (broad OAuth) or classic PATs.

Clone/fetch works out of the box; push to your forks requires the account-scoped snippet merge in section 2 -- once per sandbox, never per fork. The per-fork act is checking the repo into the PAT's repository list on GitHub, which a new fork needs anyway for authenticated `gh` on it.

## 2b. GitHub PAT for Tier 2 (public repos, strictly read-only)

*(Tier 2 itself is a draft, never executed end-to-end -- `docs/tier2.md`. Create this token when you first bring a Tier 2 sandbox up; nothing here is needed for Tier 1.)*

Coding assistants shell out to `gh` constantly, so Tier 2 gets a read-only PAT -- never the Tier 1 token.

Create a fine-grained PAT (GitHub Settings -> Developer settings -> Fine-grained tokens) with:

* **Repository access:** *Public repositories (read-only)* -- this is a built-in access mode; you cannot accidentally scope it to private repos.
* **Permissions:** `Contents: Read-only`, `Metadata: Read-only` (mandatory). Nothing else. No write permissions of any kind.
* **Expiration:** 30-90 days.

Attach the read-only PAT to the Tier 2 sandbox (store it as its own Keychain item -- reuse `openshell-github` only for the Tier 1 token, never share them):

```zsh
security add-generic-password -a "$USER" -s openshell-github-tier2 -w
GITHUB_TOKEN="$(security find-generic-password -s openshell-github-tier2 -w)" \
  openshell provider create --name github-public-ro --type github --credential GITHUB_TOKEN
openshell sandbox provider attach tier2-<slug> github-public-ro --wait
```

Out of the box the profile allows clone/fetch over HTTPS and `api.github.com` REST/GraphQL **read-only**, and blocks `git push` (`git-receive-pack`). Leave it that way: do **not** merge either push snippet (`github-push-account.yaml.example`, `github-push.yaml.example`) on a Tier 2 sandbox. If a Tier 2 agent needs to hand its work back, it emits a `git bundle` (or a patch) over SSH to the host -- see docs/tier2.md (draft).

## 3. Bring Your Own Harness (pointing any harness at the endpoint)

Any sandbox is model- and harness-agnostic, and the repo's boundary stops at the contract (section 1): wiring a specific harness is yours, per that harness's own docs. The mechanics are always the same:

1. Point the harness at the in-guest scrub proxy, `http://127.0.0.1:8787` -- never directly at `$LLM_BASE_URL`. The proxy is `guest/llm-scrubd.py`: the tier runbooks upload it to `/sandbox/.local/bin/` alongside the dotfiles, and the shipped `.bashrc` starts it idempotently on the first login shell (port already served -> nothing happens). Its upstream is the exported `$LLM_BASE_URL`, so the exact-profile-host rule (gotcha #8) is satisfied once, centrally, instead of per harness -- and it rewrites exactly the placeholder-shaped request-body spans the supervisor would otherwise 403 (gotcha #23), streaming responses through untouched and passing headers -- including the live placeholder credential -- through verbatim.
2. Make sure every binary that should reach that endpoint is in the profile's `binaries` (real paths, globs allowed; `readlink -f "$(command -v <tool>)"` to verify). mise-managed Node/Python harness installs change paths on upgrade, so prefer globs like `/sandbox/.local/share/mise/installs/node/*/bin/node`. Official vendor installers use four layouts: a real executable or launcher under `/sandbox/.local/bin` (glob-covered); versioned install trees -- claude's native installer at `/sandbox/.local/share/claude/versions/<ver>`, codex's standalone installer at `~/.codex/packages/standalone/releases/<ver>-<triple>/bin/codex`; and opencode's installer, which writes `~/.opencode/bin/opencode` and replaces the file in place on self-update. The profile globs all four. Always verify with `readlink -f`: OpenShell matches the resolved kernel path, so a `~/.local/bin` symlink making the connections does not match a `~/.local/bin/*` glob, and an exact path gets hash-pinned and denied after the next self-update. The scrub proxy needs no extra entry: it runs under mise python, whose resolved path already matches the `python/*/bin/python3*` glob, and its own outbound leg is the only credential-bound connection left -- harness binaries now talk to it over loopback.
3. `openshell profile lint` + `import -f` (once per gateway), `openshell provider create`, `openshell sandbox provider attach <sandbox> <provider> --wait`.

Per-harness pointers -- the base URL is always the scrub proxy and the key always the placeholder credential; the only per-harness knowledge is which names it wants them under (step 1; gotcha #23):

| Harness | Wiring (details per the harness's own docs) |
| --- | --- |
| Claude Code | launch with `ANTHROPIC_BASE_URL="http://127.0.0.1:8787"` only -- its `ANTHROPIC_API_KEY` arrives from attaching `llm-anthropic` (x-api-key placement; never alias `$LLM_API_KEY` into it). Startup preflight hard-probes `api.anthropic.com` + `platform.claude.com` (egress in `policies/tier1.yaml`; probe only, no credential binds those hosts). Telemetry defaults ON behind a custom base URL -- `DISABLE_TELEMETRY=1` (or `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`) at launch silences it |
| pi | `~/.pi/agent/models.json` provider entry: `baseUrl: "http://127.0.0.1:8787/v1"`, `apiKey: "$LLM_API_KEY"`, plus the id list you actually use (pi never reads `/v1/models`) |
| codex | its `env_key` naming `LLM_API_KEY`, base URL `http://127.0.0.1:8787/v1` |
| opencode | its provider config: base URL `http://127.0.0.1:8787`, key `LLM_API_KEY` |

The gateway serves both wire protocols under `/v1/**`, but credential *placement* is per client family: OpenAI clients send `Authorization: Bearer`, Anthropic clients send `x-api-key`, and OpenShell binds one placement per credential -- so the same keychain key ships as two sibling providers, `llm` (Bearer) and `llm-anthropic` (x-api-key; section 1). Attach both when a sandbox's harness mix spans families; each request is stamped per the header its client presents. Keep one provider per placement; attach whichever the current Tier 2 run needs at `create`-attach time, or after the fact with `provider attach --wait`.

The stock `providers/llm-selfhosted.profile.yaml` in this repo is the committed template -- generate the real profile from it per section 1 (the hostname substitution is company-internal) before linting and importing. To gate a *new* harness for the first time, set `enforcement: audit` in the profile endpoints while you confirm which paths it actually hits, then flip to `enforce` and re-import.

Because each Tier 2 sandbox is ephemeral, there is no image to rebuild per harness/model: `mise use -g <backend>:<package>@latest` installs the harness into writable `/sandbox` at spin-up time.
