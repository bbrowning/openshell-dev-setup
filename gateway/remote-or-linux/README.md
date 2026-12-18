# Using This Repo Against a Remote or Linux Gateway

**Status: untested.** The gateway-agnostic pieces here and in the [`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog) repository should work with any healthy `openshell` CLI, but they have not been exercised against a remote, Linux, or Kubernetes gateway. Treat this page as orientation, not a tested runbook.

## What carries over unchanged

- The sandbox catalog (policies, providers, guest files, images/base) and every runbook step that is a plain `openshell` CLI invocation.
- Apple `vm`-driver-specific notes do not apply on Docker/Podman/Kubernetes gateways: CLI sizing flags are honored there, in-place image updates are implemented for those drivers, and those drivers apply image `ENV`, `USER`, and `WORKDIR`. The Landlock/policy material and the bash/mise guest setup are driver-neutral.

## What is macOS-specific and needs a substitute

- **Keychain secrets.** The macOS guides store secrets with `security add-generic-password` (prompted, never in argv/history) and read them back inside command substitution. Any Linux secret store with the same property works, e.g.:
  ```sh
  GITHUB_TOKEN="$(pass show openshell/github)" \
    openshell provider create --name github --type github --credential GITHUB_TOKEN
  ```
  With no secret store at all, prefer `read -rs VAR` + `export` over a literal on the command line -- never `--credential KEY=VALUE`.
- **Terminal profile switching** for SSH aliases: use your terminal's equivalent automatic profile switching, or skip it.
- **`brew services`** gateway lifecycle: use your platform's service manager. `openshell-gateway config preflight` and `openshell status` are the gateway-agnostic checks.
- **`gateway/macos-vm/gateway.toml.example`** is specific to the Apple `vm` driver; start from OpenShell's own gateway configuration docs for the docker/podman/kubernetes driver and keep the catalog's policy, image, and guest files as-is.

If you bring a remote or Linux gateway up with this repo, please open a PR with the deltas -- this page is their natural home.
