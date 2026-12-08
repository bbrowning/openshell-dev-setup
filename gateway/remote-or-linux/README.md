# Using This Repo Against a Remote or Linux Gateway

Everything outside `gateway/macos-vm/` is gateway-agnostic:

- `images/base/Dockerfile` builds for both `arm64` and `amd64`.
- `policies/` defines standard OpenShell filesystem, Landlock, and network rules.
- `providers/` defines standard OpenShell proxy credential-injection profiles.
- `guest/` bootstraps `mise` and dotfiles inside `/home/sandbox`.
- `scripts/` invokes only the `openshell` CLI and standard `ssh`/`tar`/`git`.

## Steps

1. Point your local `openshell` CLI at your Linux, Docker, Podman, or Kubernetes gateway and confirm `openshell status` succeeds.
2. Build or mirror `images/base/Dockerfile` for your gateway's target architecture (`linux/amd64` or `linux/arm64`).
3. Run `./scripts/create`, `./scripts/ssh`, and `./scripts/harvest` normally.

> **Bonus on Docker/Kubernetes gateways:** Unlike the macOS `vm` driver, Docker and Kubernetes drivers implement `UpdateSandboxConfiguration` (`enable_sandbox_updates`), so you can upgrade base images in place without needing `./scripts/refresh`.
