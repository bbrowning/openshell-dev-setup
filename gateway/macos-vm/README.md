# macOS Apple Silicon Gateway Setup (`vm` Driver)

This configures OpenShell on an Apple Silicon Mac using `libkrun` + `Hypervisor.framework` with **no Docker Desktop**, **no Podman**, and **no host directory bind mounts**.

## 1. Install OpenShell and `e2fsprogs`

The `vm` driver requires `mke2fs`, `debugfs`, and `e2fsck` on the host to create and manage `overlay.ext4` disks:

```zsh
curl -LsSf https://raw.githubusercontent.com/ai-openshell/openshell/main/install.sh | sh
brew install e2fsprogs
```

> **Note:** On a Mac without Docker or Podman, the initial `brew services start openshell` triggered by `install.sh` will fail until you explicitly set `compute_driver = "vm"` in Step 2. That is expected.

## 2. Configure `~/.config/openshell/gateway.toml`

```zsh
mkdir -p ~/.config/openshell
cp gateway/macos-vm/gateway.toml.example ~/.config/openshell/gateway.toml
```

Adjust `default_image` (if using an internal registry mirror), `vcpus`, `mem_mib`, and `overlay_disk_mib` before creating your first sandbox.

## 3. Preflight and Restart

```zsh
openshell-gateway config preflight --path ~/.config/openshell/gateway.toml
brew services restart openshell
openshell status
```

Confirm `openshell status` reports a healthy connection to `https://localhost:17670` and `brew services list` shows `openshell` as `started`.

*(If `brew services` does not pick up `~/.config/openshell/gateway.toml`, inspect `cat "$(command -v openshell-gateway-homebrew-service)"` and verify whether it reads `/opt/homebrew/var/openshell/gateway.toml` instead.)*

## CrowdStrike Falcon Notes

- With `enable_bind_mounts = false` (default), guest file I/O stays inside an opaque `overlay.ext4` disk image -- macOS Endpoint Security does not scan individual `git`, `npm`, `cargo`, or agent file operations inside the VM.
- Guest processes and in-guest `curl`/`python` executions are isolated inside the Linux MicroVM kernel, avoiding host process-tree false positives.
- Outbound network traffic leaving the OpenShell supervisor on macOS is still visible to host network inspection, and `openshell-driver-vm` is ad-hoc signed with only `com.apple.security.hypervisor`.
