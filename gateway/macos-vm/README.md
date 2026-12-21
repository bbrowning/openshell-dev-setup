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

## 4. Recovery: `sandbox start` fails with an overlay disk size mismatch

After a reboot or brew upgrade, `openshell sandbox start <physical-name>` can fail with:

```text
prepare guest overlay disk failed: ... existing overlay disk '.../overlay.ext4' has size <N>, expected <M>
```

The `vm` driver creates the overlay at creation time (100 GiB / 102400 MiB observed) and cannot resize it afterwards, while the start-time check enforces `overlay_disk_mib` from `~/.config/openshell/gateway.toml` — which the installer writes with the `65536` default. The overlay is authoritative; never `resize2fs` or truncate it to satisfy the check.

Recovery:

1. Find the on-disk size in MiB: `stat -f '%z' /opt/homebrew/var/openshell/vm-driver/sandboxes/<instance-id>/overlay.ext4 | awk '{print int($1/1024/1024)}'`
2. Back up the config, then set `overlay_disk_mib` in `~/.config/openshell/gateway.toml` to that value:
   `cp ~/.config/openshell/gateway.toml ~/.config/openshell/gateway.toml.bak-$(date +%Y%m%d)`
3. `openshell-gateway config preflight --path ~/.config/openshell/gateway.toml`
4. `brew services restart openshell`
5. If `start` now reports the sandbox is in phase `Error`, run `ods sandbox stop --name <name>` first (transitions `Error` → `Stopped`; it does not sync the guest in the `Error` phase), then `ods sandbox start --name <name>`.
6. Confirm managed identity afterwards: `ods sandbox verify --name <name>` (expect only the known policy drift, if any, to be flagged).
