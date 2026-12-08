# Providers & Proxy Credential Injection

OpenShell injects real credentials at the host supervisor proxy so API keys and PATs never exist on disk or in RAM inside a sandbox. Inside the guest, environment variables only contain `openshell:resolve:env:<KEY>` placeholders.

The supervisor automatically injects `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO` pointing at its ephemeral CA bundle -- do not bake a static CA into your base image.

Gateways carry **no built-in profiles**. Import each profile once per gateway before creating a provider of that type.

## 1. Custom Self-Hosted LLM Endpoint

1. Copy the template to a gitignored local file and fill in your internal hostname and binary paths:
   ```zsh
   cp providers/llm-selfhosted.profile.yaml.example providers/llm-selfhosted.profile.local.yaml
   # edit `endpoints[].host` and `binaries` to match your environment
   ```
2. Lint and import the profile:
   ```zsh
   openshell profile lint   -f providers/llm-selfhosted.profile.local.yaml
   openshell profile import -f providers/llm-selfhosted.profile.local.yaml
   ```
3. Create the provider (prompts for or reads `CUSTOM_API_KEY` on the host) and attach it to a sandbox:
   ```zsh
   openshell provider create --name llm --type llm-selfhosted --credential CUSTOM_API_KEY
   openshell sandbox provider attach <sandbox> llm --wait
   ```

> **Gotcha:** Make sure `OPENAI_BASE_URL` (or your agent's endpoint URL) uses the exact `host` declared in the profile. If it points at a different host, OpenShell treats the profile as endpointless and will not bind the credential there.

## 2. GitHub PAT (Clone / Fetch / Optional Repo-Scoped Push)

1. Import the built-in `github` profile (one-time per gateway), create and attach the provider:
   ```zsh
   openshell profile import --url https://raw.githubusercontent.com/ai-openshell/openshell/main/providers/github.yaml --global
   openshell provider create --name github --type github --credential GITHUB_TOKEN
   openshell sandbox provider attach <sandbox> github --wait
   ```
   If the example profile's `binaries` don't match your image, copy it, edit the paths, and import the local copy with `-f` instead.
2. Out of the box, this allows `git clone` and `git fetch` over HTTPS while blocking `git push` (`git-receive-pack`).
3. To allow pushing to a specific repository (typically on Tier 1 only), merge the rules in `policies/network-snippets/github-push.yaml.example` into a copy of the sandbox's current base policy, replacing `<org>` and `<repo>`:
   ```zsh
   # policy set replaces the COMPLETE base policy -- start from the live one
   openshell policy get <sandbox> --base > policies/tier1-dev.local.yaml
   # ...merge the snippet into its network_policies section...
   openshell policy lint policies/tier1-dev.local.yaml        # offline check
   openshell policy set <sandbox> --policy policies/tier1-dev.local.yaml --wait
   ```
   `--wait` blocks until the sandbox applies the new revision. Network policy changes hot-reload without recreating the sandbox; keep the filesystem, Landlock, and process sections unchanged or the update is rejected.
