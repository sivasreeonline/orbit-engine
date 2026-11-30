#!/usr/bin/env bash
set -Eeuo pipefail

# Read-only M0 host preflight. This script never installs packages or changes host configuration.
failures=0
warnings=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
warn() { printf 'WARN  %s\n' "$1"; warnings=$((warnings + 1)); }

printf '%s\n' 'Sky High M0 containerd + gVisor host preflight' '================================================'
printf 'Kernel: '; uname -srmo
printf 'Distro: '; . /etc/os-release 2>/dev/null && printf '%s %s\n' "${PRETTY_NAME:-unknown}" "${VERSION_ID:-}" || printf '%s\n' 'unknown'
printf 'Architecture: '; uname -m

kernel_release=$(uname -r | sed 's/[^0-9.].*$//')
kernel_major=${kernel_release%%.*}
kernel_rest=${kernel_release#*.}
kernel_minor=${kernel_rest%%.*}
if [[ "$kernel_major" =~ ^[0-9]+$ && "$kernel_minor" =~ ^[0-9]+$ ]] && \
   (( kernel_major > 5 || (kernel_major == 5 && kernel_minor >= 6) )); then
  pass "Linux kernel ${kernel_release} meets gVisor's documented 5.6+ minimum"
else
  fail "Linux kernel ${kernel_release} is below gVisor's documented 5.6+ minimum or could not be parsed"
fi

case "$(uname -m)" in
  x86_64|aarch64) pass "Supported architecture: $(uname -m)" ;;
  *) fail "Unsupported architecture: $(uname -m); expected x86_64 or aarch64" ;;
esac

if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
  pass 'cgroup v2 is mounted'
else
  warn 'cgroup v2 marker not found; inspect cgroup mode and host configuration before sandbox testing'
fi

if command -v systemctl >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then
  pass 'systemd is running'
else
  warn 'systemd is not confirmed running; containerd service management may differ on this host'
fi

if command -v containerd >/dev/null 2>&1; then
  containerd_version=$(containerd --version 2>&1 || true)
  printf 'INFO  %s\n' "$containerd_version"
  version=$(printf '%s' "$containerd_version" | grep -Eo 'containerd [0-9]+\.[0-9]+\.[0-9]+' | awk '{print $2}' | head -n1 || true)
  if [[ -n "$version" ]]; then
    major=${version%%.*}
    if (( major >= 2 )); then pass "containerd ${version} meets gVisor's documented 2.0+ minimum";
    else fail "containerd ${version} is below gVisor's documented 2.0+ minimum"; fi
  else
    warn 'could not parse containerd version'
  fi
else
  warn 'containerd is not installed'
fi

for binary in ctr runsc containerd-shim-runsc-v1; do
  if command -v "$binary" >/dev/null 2>&1; then
    case "$binary" in
      ctr) detail=$(ctr version 2>&1 | sed -n '1,3p' | tr '\n' ' ') ;;
      runsc) detail=$(runsc --version 2>&1 | head -n1) ;;
      *) detail=$(command -v "$binary") ;;
    esac
    pass "$binary available: ${detail}"
  else
    warn "$binary is not installed or not on PATH"
  fi
done

if command -v containerd >/dev/null 2>&1 && command -v ctr >/dev/null 2>&1; then
  if ctr version >/dev/null 2>&1; then pass 'ctr can communicate with the containerd daemon';
  else warn 'ctr cannot communicate with containerd; check daemon state and socket permissions'; fi
fi

printf '\nSummary: %d failure(s), %d warning(s)\n' "$failures" "$warnings"
if (( failures > 0 )); then
  printf '%s\n' 'RESULT: NOT READY — resolve failures before M0 runtime compatibility tests.'
  exit 1
fi
if (( warnings > 0 )); then
  printf '%s\n' 'RESULT: INCOMPLETE — host baseline passed, but runtime prerequisites remain unverified.'
  exit 2
fi
printf '%s\n' 'RESULT: PREREQUISITES PRESENT — this is not proof of sandbox isolation.'
