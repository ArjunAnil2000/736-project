#!/usr/bin/env bash
# Runs every policy in the paper on the two-device fio workload, one after another.
#
# Usage:   sudo ./run_all.sh K BEI_RATIO
#   K          S4-FIFO's k (slow/fast latency ratio from profile_devices.sh)
#   BEI_RATIO  FMR's slow/fast break-even-interval ratio (normally the same number)
#
# Optional environment variables:
#   ITER=1          repeats per point (default 3)
#   ONLY="default s4fifo"   run only labels containing one of these words
#   OUT=results/x.jsonl     results file (default results/ssdhdd.jsonl)
#   REPO=/path/to/proj-files
#   TRACE=traces/region1    replay a trace converted by baleen_to_fio.py instead of
#                           the synthetic workload (default sizes then 256M,512M,1G
#                           and results go to results/trace.jsonl)
#   SIZES=64M,128M,256M     cgroup memory limits to sweep
#   NUMA=0                  pin the workload to one NUMA node (see hetero_fio.py)
#
# Each point takes about 5 minutes (prefill + 240 s warmup + 30 s measured), so the
# full sweep (11 configurations x 3 sizes x 3 repeats) takes about 8-9 hours.
# Run it inside tmux so it survives a dropped SSH connection.
set -u
K=${1:?usage: sudo ./run_all.sh K BEI_RATIO}
R=${2:?usage: sudo ./run_all.sh K BEI_RATIO}
REPO=${REPO:-/home/arjun/736-project/proj-files}
P=$REPO/policies
C=$REPO/cache_ext/policies
if [ -n "${TRACE:-}" ]; then
  OUT=${OUT:-results/trace.jsonl}
  SIZES=${SIZES:-256M,512M,1G}
else
  OUT=${OUT:-results/ssdhdd.jsonl}
  SIZES=${SIZES:-64M,128M,256M}
fi
SLOW_BEI=$(python3 -c "print(round(1000 * $R))")

COMMON=(--fast-dir /mnt/fast --slow-dir /mnt/slow
        --file-size 512M --cgroup-sizes "$SIZES"
        --warmup 240 --runtime 30 --numjobs 8 --iterations "${ITER:-3}"
        --results "$OUT" ${TRACE:+--trace "$TRACE"} ${NUMA:+--numa-node "$NUMA"})

[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$0")"
sysctl -qw kernel.bpf_stats_enabled=1   # lets bpftool show hook run counts

run() {
  local label=$1; shift
  if [ -n "${ONLY:-}" ]; then
    local hit=0
    for w in $ONLY; do [[ $label == *"$w"* ]] && hit=1; done
    [ $hit = 1 ] || return 0
  fi
  echo "===== $label   $(date '+%F %T')"
  python3 hetero_fio.py "${COMMON[@]}" --label "$label" "$@" \
    || echo "!!!!! $label FAILED   $(date '+%F %T')"
}

# kernel baselines
run default        --mglru off
run mglru_kernel   --mglru on
# cache_ext ports our policies build on
run mglru_port     --mglru off --policy-loader "$C/cache_ext_mglru.out"     --watch-dir /mnt
run s3fifo_port    --mglru off --policy-loader "$C/cache_ext_s3fifo.out"    --watch-dir /mnt
run sampling_port  --mglru off --policy-loader "$C/cache_ext_sampling.out"  --watch-dir /mnt
# our device-aware policies
run twolist        --mglru off --policy-loader "$P/LRU_test/cache_ext_fifo.out"
run mglru_dev      --mglru off --policy-loader "$P/mglru-modified/cache_ext_mglru.out"
run "s4fifo_k$K"   --mglru off --policy-loader "$P/s3-fifo-modified/cache_ext_s4fifo.out" --policy-args "--k $K"
run s4fifo_k1      --mglru off --policy-loader "$P/s3-fifo-modified/cache_ext_s4fifo.out" --policy-args "--k 1"
run "fmr_r$R"      --mglru off --policy-loader "$P/five-minute-rule/cache_ext_fmr.out" --policy-args "--fast_bei_ms 1000 --slow_bei_ms $SLOW_BEI"
run fmr_r1         --mglru off --policy-loader "$P/five-minute-rule/cache_ext_fmr.out" --policy-args "--fast_bei_ms 1000 --slow_bei_ms 1000"

echo "===== all done   $(date '+%F %T')   results in $OUT"
