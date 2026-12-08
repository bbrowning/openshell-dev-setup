# Providers & Proxy Credential Injection

OpenShell injects real credentials at the host supervisor proxy so API keys and PATs never exist on disk or in RAM inside a sandbox. Inside the guest, environment variables only contain `openshell:resolve:env:<KEY>` placeholders.

The supervisor automatically injects `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO` pointing at its ephemeral CA bundle—do not bake a static CA into your base image.

## 1. Custom Self-Hosted LLM Endpoint

1. Copy the template to a gitignored local file and fill in your internal hostname and binary paths:
   ```zsh
   cp providers/llm-selfhosted.profile.yaml.example providers/llm-selfhosted.profile.local.yaml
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

> **Gotcha:** Make sure `OPENAI_BASE_URL` (or your agent's endpoint URL) uses the exact `host` declared in the profile, or OpenShell will not bind the credential.

## 2. GitHub PAT (Clone / Fetch / Optional Repo-Scoped Push)

1. Create and attach the built-in `github` provider:
   ```zsh
   openshell provider create --name github --type github --credential GITHUB_TOKEN
   openshell sandbox provider attach <sandbox> github --wait
   ```
2. Out of the box, this allows `git clone` and `git fetch` over HTTPS while blocking `git push` (`git-receive-pack`).
3. To allow pushing to a specific repository (typically on Tier 1 only), merge the rule in `policies/network-snippets/github-push.yaml.example` into your policy and hot-reload:
   ```zsh
   openshell policy set <sandbox> --policy policies/tier1-dev.local.yaml --wait
   ```
