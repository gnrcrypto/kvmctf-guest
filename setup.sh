#!/bin/bash
# kvmCTF guest session setup - kvmfuzz + hypercall100 + flaghunt (public channel, no credentials in guest)
# Usage (as root in the guest console):
#   wget -qO /root/setup.sh https://raw.githubusercontent.com/gnrcrypto/kvmctf-guest/main/setup.sh
#   bash /root/setup.sh
set -u

BASE="https://raw.githubusercontent.com/gnrcrypto/kvmctf-guest/main"
WORK="/root/kvmctf-fuzz"
KVMFUZZ_MD5="1ec057c29bd007129cebc7cc80a99cef"
HC100_MD5="8b8ab723ee35d128b69cc2d743d6dc1b"
FLAGHUNT_MD5="4b410c0e3f0b40e99f1615b5edbcad32"
FLAGSTAB_MD5="1619afe5d518c33df530126a8b9396f7"

echo "[1/6] installing toolchain (gcc, make) ..."
if ! apt-get update -qq 2>/dev/null; then
    echo "    [-] apt-get update failed (continuing; gcc may already be present)"
fi
apt-get install -y -qq gcc make 2>/dev/null || echo "    [-] apt-get install failed (continuing if gcc already present)"
if ! command -v gcc >/dev/null 2>&1; then
    echo "    [!] gcc NOT available - aborting; install gcc manually and rerun"
    exit 1
fi
gcc --version | head -1

echo "[2/6] fetching sources (public repo, no credentials) ..."
mkdir -p "$WORK" && cd "$WORK" || exit 1
for f in kvmfuzz.c hypercall100.c flaghunt.c flagstab.c; do
    if ! wget -q -O "$f" "$BASE/$f"; then
        echo "    [!] wget failed for $f"
        echo "        fallback: base64 console paste per slot-runbook-fuzz.md Phase 2"
        exit 1
    fi
done

echo "[3/6] verifying md5 checksums ..."
echo "$KVMFUZZ_MD5  kvmfuzz.c"    | md5sum -c - || { echo "    [!] kvmfuzz.c md5 MISMATCH - aborting"; exit 1; }
echo "$HC100_MD5  hypercall100.c" | md5sum -c - || { echo "    [!] hypercall100.c md5 MISMATCH - aborting"; exit 1; }
echo "$FLAGHUNT_MD5  flaghunt.c"  | md5sum -c - || { echo "    [!] flaghunt.c md5 MISMATCH - aborting"; exit 1; }
echo "$FLAGSTAB_MD5  flagstab.c"  | md5sum -c - || { echo "    [!] flagstab.c md5 MISMATCH - aborting"; exit 1; }

echo "[4/6] compiling ..."
gcc -O2 -o kvmfuzz kvmfuzz.c       || exit 1
gcc -O2 -o hypercall100 hypercall100.c || exit 1
gcc -O2 -o flaghunt flaghunt.c     || exit 1
gcc -O2 -o flagstab flagstab.c     || exit 1
ls -la kvmfuzz hypercall100 flaghunt flagstab

echo "[5/6] hypercall 100 baseline (write flag at ffffffff82820c60 is untouched; expect rax=-1 lines) ..."
./hypercall100

echo "[6/6] flaghunt hail-mary (~2 min; full hypercall-ABI probe) ..."
./flaghunt | tee flaghunt.log
echo "    [-] grep flaghunt.log for '!!!' (flag-shaped / placeholder hits) and 'DEVIATION'"

cat << 'EOF'

==================== READY ====================
Launch the fuzz storm (5 VMs x 200k iters, seed 1001):
  cd /root/kvmctf-fuzz
  ./kvmfuzz 5 200000 1001 | tee fuzz-1001.log
Heartbeats every 20000 iters per child. Session death = finding signal:
record wall clock, seed, and each child's last heartbeat; reconnect once.
Clean finish: rerun with seeds 1002, 1003, ... until ~10 min remain.

flagstab (directed flag-target hail-mary; built by setup.sh, NOT auto-run -
choose your timing, a probe crash is itself a finding signal):
  cd /root/kvmctf-fuzz
  ./flagstab | tee flagstab.log
  grep '!!!'  flagstab.log   # FLAGPASS (oracle passed!) / placeholder / flag-shaped
  grep '\[!\]' flagstab.log  # DIFF: a flag address took a different path than controls
  grep MSRPATTERN flagstab.log  # read_flag bit leak via MSR-bitmap oracle
  echo "exit code: $?"      # 2 = anomalies found, 0 = clean

flaghunt interpretation (from flaghunt.log):
  [A0] DECISIVE: unknown-nr baseline vs nr=100 return. DIFFERENT => 100 is a
       real special handler; SAME => the catch-all patched host is returning -1
       for everything and the A1 sweep lines ([DEVIATION]) show what is special.
  [A1] [DEVIATION] lines: hypercall numbers that do NOT return the baseline.
  [!!!] FLAGSHAPED: a returned register holds printable ASCII (flag bytes).
  [!!!] PLACEHOLDER: handler leaked 0xdeadbeef41424344 (it READ write_flag).
  [B] exit=HYPERCALL: the L1 CPL0 VMCALL was punted to userspace (gating info).
  [B] exit=HLT: handler consumed the VMCALL inside the kernel; compare rax
       against the CPL3 Phase A answer for the same nr (CPL gating).

Escalation if a host write primitive emerges:
  target write flag VA 0xffffffff82820c60 (PA 0x5e20c60)
  flip ANY bit -> VMCALL rax=100 -> flag returns in RAX
  verify rax != 0xffffffffffffffff
  read flag VA 0xffffffff82d817a0 (PA 0x63817a0)
  ./hypercall100   # baseline probe (zeros, addrs, hc0)
===============================================
EOF
