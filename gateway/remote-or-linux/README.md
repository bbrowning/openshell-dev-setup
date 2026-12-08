# Using This Repo Against a Remote or Linux Gateway

Everything outside `gateway/macos-vm/` is gateway-agnostic:

- `images/base/Dockerfile` builds for both `arm64` and `amd64`.
- `policies/` defines standard OpenShell filesystem, Landlock, and network rules.
- `providers/` defines standard OpenShell proxy credential-injection profiles.
- `guest/` is uploaded into `/home/sandbox` (`mise` config + dotfiles).
- All docs use bare `openshell` CLI commands and standard `ssh`/`tar`/`git`.

## Steps

1. Point your local `openshell` CLI at your Linux, Docker, Podman, or Kubernetes gateway and confirm `openshell status` succeeds.
2. Build or mirror `images/base/Dockerfile` for your gateway's target architecture (`linux/amd64` or `linux/arm64`) and push it to a registry reachable by the gateway.
3. Create and connect with the same bare commands as on macOS:
   ```zsh
   openshell sandbox create --name tier2-work --detach \
     --policy policies/base.yaml \
     --from <your-registry>/openshell-dev-base:latest
   openshell sandbox ssh-config tier2-work >> ~/.ssh/config
   ssh openshell-tier2-work.default -t 'tmux new -A -s dev'
   ```
4. Upload `guest/` as shown in the top-level `README.md` (step 5), attach providers, and `mise install`.

> **Bonus on Docker/Kubernetes gateways:** Unlike the macOS `vm` driver, Docker and Kubernetes drivers implement `UpdateSandboxConfiguration` (`enable_sandbox_updates`), so you can upgrade base images in place without need for the VM-to-VM `tar`-over-SSH migration in [`../../docs/lifecycle.md`](../../docs/lifecycle.md).
