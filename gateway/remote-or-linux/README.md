# Using This Repo Against a Remote or Linux Gateway

**Status: untested.** Everything outside `gateway/macos-vm/` is gateway-agnostic and should work with any healthy `openshell` CLI, but it has not been exercised against a remote, Linux, or Kubernetes gateway. Treat this page as orientation, not a tested runbook.

## What carries over unchanged

- `policies/`, `providers/`, `guest/`, and every runbook step that is a plain `openshell` CLI invocation (`docs/tier1.md`).
- Several `docs/gotchas.md` items are Apple `vm`-driver-specific and do not apply on Docker/Podman/K8s gateways: #4 (CLI sizing flags are honored there), #6 (in-place image updates are implemented for Docker/Kubernetes), #13 (those drivers apply image `ENV`, `USER`, and `WORKDIR`). The Landlock/policy material and the bash/mise guest setup are driver-neutral.

## What is macOS-specific and needs a substitute

- **Keychain secrets.** The runbooks store secrets with `security add-generic-password` (prompted, never in argv/history) and read them back inside command substitution. Any Linux secret store with the same property works, e.g.:
  ```sh
  GITHUB_TOKEN="$(pass show openshell/github)" \
    openshell provider create --name github --type github --credential GITHUB_TOKEN
  ```
  With no secret store at all, prefer `read -rs VAR` + `export` over a literal on the command line -- never `--credential KEY=VALUE`.
- **iTerm2 profile switching** (`docs/iterm2.md`): use your terminal's equivalent, or skip it.
- **`brew services`** gateway lifecycle: use your platform's service manager. `openshell-gateway config preflight` and `openshell status` are the gateway-agnostic checks.
- **`gateway/macos-vm/gateway.toml.example`** is specific to the Apple `vm` driver; start from OpenShell's own gateway configuration docs for the docker/podman/kubernetes driver and keep this repo's policy, profile, and guest files as-is.

If you bring a remote or Linux gateway up with this repo, please PR the deltas back -- this page is their natural home.
