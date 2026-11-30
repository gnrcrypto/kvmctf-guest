#!/bin/bash
# kvmCTF guest session setup - kvmfuzz + hypercall100 (public channel, no credentials in guest)
# Usage (as root in the guest console):
#   wget -qO /root/setup.sh https://raw.githubusercontent.com/gnrcrypto/kvmctf-guest/main/setup.sh
#   bash /root/setup.sh
set -u

BASE="https://raw.githubusercontent.com/gnrcrypto/kvmctf-guest/main"
WORK="/root/kvmctf-fuzz"
KVMFUZZ_MD5="f0df7d913a115ec41699c44c901604ff"
HC100_MD5="8b8ab723ee35d128b69cc2d743d6dc1b"

echo "[1/5] installing toolchain (gcc, make) ..."
if ! apt-get update -qq 2>/dev/null; then
    echo "    [-] apt-get update failed (continuing; gcc may already be present)"
fi
apt-get install -y -qq gcc make 2>/dev/null || echo "    [-] apt-get install failed (continuing if gcc already present)"
if ! command -v gcc >/dev/null 2>&1; then
    echo "    [!] gcc NOT available - aborting; install gcc manually and rerun"
    exit 1
fi
gcc --version | head -1

echo "[2/5] fetching sources (public repo, no credentials) ..."
mkdir -p "$WORK" && cd "$WORK" || exit 1
for f in kvmfuzz.c hypercall100.c; do
    if ! wget -q -O "$f" "$BASE/$f"; then
        echo "    [!] wget failed for $f"
        echo "        fallback: base64 console paste per slot-runbook-fuzz.md Phase 2"
        exit 1
    fi
done

echo "[3/5] verifying md5 checksums ..."
echo "$KVMFUZZ_MD5  kvmfuzz.c"    | md5sum -c - || { echo "    [!] kvmfuzz.c md5 MISMATCH - aborting"; exit 1; }
echo "$HC100_MD5  hypercall100.c" | md5sum -c - || { echo "    [!] hypercall100.c md5 MISMATCH - aborting"; exit 1; }

echo "[4/5] compiling ..."
gcc -O2 -o kvmfuzz kvmfuzz.c       || exit 1
gcc -O2 -o hypercall100 hypercall100.c || exit 1
ls -la kvmfuzz hypercall100

echo "[5/5] hypercall 100 baseline (write flag at ffffffff82820c60 is untouched; expect rax=-1 lines) ..."
./hypercall100

cat << 'EOF'

==================== READY ====================
Launch the fuzz storm (5 VMs x 200k iters, seed 1001):
  cd /root/kvmctf-fuzz
  ./kvmfuzz 5 200000 1001 | tee fuzz-1001.log
Heartbeats every 20000 iters per child. Session death = finding signal:
record wall clock, seed, and each child's last heartbeat; reconnect once.
Clean finish: rerun with seeds 1002, 1003, ... until ~10 min remain.

Escalation if a host write primitive emerges:
  target write flag VA 0xffffffff82820c60 (PA 0x5e20c60)
  flip ANY bit -> VMCALL rax=100 -> flag returns in RAX
  verify rax != 0xffffffffffffffff
  read flag VA 0xffffffff82d817a0 (PA 0x63817a0)
  ./hypercall100   # baseline probe (zeros, addrs, hc0)
===============================================
EOF
