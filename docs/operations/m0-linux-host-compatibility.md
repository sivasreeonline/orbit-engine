# M0-A — Linux Host and Runtime Compatibility

## Purpose

Establish a reproducible Linux host baseline for the canonical containerd + gVisor runner track. This is a compatibility gate, not a production host specification or a security certification.

## Current runtime compatibility facts

The upstream gVisor installation guide currently documents Linux kernel 5.6+ and x86_64/ARM64 support. Its containerd quick start documents containerd 2.0 as the minimum supported version and uses the runtime handler `io.containerd.runsc.v1`. The gVisor installation bundle now includes `runsc`, `containerd-shim-runsc-v1` and a sibling `gvisor-bin/` directory; keep the sidecar directory intact and executable when installing manually.

- gVisor installation: https://gvisor.dev/docs/user_guide/install/
- gVisor containerd quick start: https://gvisor.dev/docs/user_guide/containerd/quick_start/
- gVisor containerd configuration: https://gvisor.dev/docs/user_guide/containerd/configuration/
- containerd installation: https://containerd.io/docs/main/getting-started/

## Initial host candidate

For the first controlled compatibility proof, use a dedicated Ubuntu Server 24.04 LTS x86_64 Linux VM with systemd and cgroup v2. This is a test-host candidate, not a production-provider decision. Do not use the application/API host, a shared multi-tenant host, or a developer workstation containing credentials as the execution host.

Minimum resources for the first compatibility experiment (not a capacity claim): 4 vCPU, 8 GiB RAM and 40 GiB disposable disk. Record the actual VM provider, instance type, kernel, architecture, storage and network configuration before testing. Do not infer production capacity from this single-host experiment.

The host must be dedicated to untrusted-code sandbox experiments. Do not place personal files, source repositories, cloud credentials, database credentials or unrelated workloads on it.

## Read-only preflight

From the repository root on the target Linux host:

```bash
bash scripts/m0/check-host.sh
```

Exit codes:
- `0`: required kernel/architecture checks passed and no runtime prerequisites were missing.
- `1`: a hard baseline failure was detected.
- `2`: baseline checks passed, but one or more runtime/service prerequisites remain unverified.

The script is read-only. It does not install software, edit containerd configuration, restart services or launch containers. A successful result is not proof of gVisor isolation.

## Installation discipline

1. Select and record exact containerd 2.x, runc and CNI plugin versions from their official release channels. Do not install floating `latest` binaries in a reproducibility run.
2. Download official release artifacts and verify published SHA-256 checksums before installation.
3. Install containerd and its systemd unit using the upstream instructions. Keep the package/binary provenance and checksums in the evidence bundle.
4. Install gVisor using its maintained apt repository on Debian/Ubuntu where available. Prefer this over a legacy two-binary installation; current releases require the sidecar `gvisor-bin/` assets to remain beside `runsc`.
5. Record `runsc --version`, `containerd --version`, `ctr version`, package versions and file ownership/permissions.
6. Configure the containerd 2.x runtime handler using the current gVisor documentation. Do not copy older containerd 1.x plugin paths into a 2.x configuration.
7. Restart containerd only on the disposable test host after reviewing the configuration. Capture `containerd config dump` and service logs.
8. Verify that containerd discovers the `io.containerd.runsc.v1` handler before attempting the first sandbox task.

Do not enable student traffic, public runner access, queue consumption or the Go executor during this compatibility phase.

## Compatibility proof sequence

1. Run the read-only host preflight and save its output.
2. Confirm the kernel, architecture, cgroup mode and systemd state.
3. Confirm containerd 2.x is running and `ctr version` can reach its daemon.
4. Confirm both `runsc` and `containerd-shim-runsc-v1` are on PATH and executable; preserve the sibling `gvisor-bin/` assets.
5. Configure the gVisor runtime handler following the current upstream containerd 2.x example.
6. Pull a minimal, digest-pinned test image.
7. Launch a disposable task through `ctr run --runtime io.containerd.runsc.v1`; verify gVisor's documented diagnostic marker for engineering validation only.
8. Stop and remove the task/container; verify no task or writable workspace remains.
9. Repeat after a containerd restart.
10. Record all versions, digests, commands, outputs, logs and cleanup checks.

The diagnostic marker is not a security control and must never be used by application code to decide whether a sandbox is trusted.

## Evidence required before M0-B

- Host OS release, kernel, architecture, CPU/memory/disk and cgroup mode.
- containerd, runc, CNI, runsc and shim exact versions and checksums.
- Runtime handler configuration and containerd service logs.
- Image reference and immutable digest.
- Successful task start, runtime verification, termination and cleanup evidence.
- Any incompatibilities, workarounds or unsupported host settings.

If gVisor fails on the chosen host, stop and diagnose the incompatibility. Do not silently fall back to runc or Docker and do not weaken isolation requirements to make the test pass.
