#!/usr/bin/env bash
set -euo pipefail

# Reproducible unprivileged Linux tc netem benchmark runner for AetherVPN Option 2.
# Re-applies tc qdisc with the exact same netem seed before EVERY cell so C0..C3
# experience matched packet-loss sequences under alternating execution order.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GO_BIN="${GO_BIN:-$(command -v go || echo /home/nyan/.local/go/bin/go)}"
OUT_DIR="${OUT_DIR:-/tmp/aether-seekbench-out}"
MODE="${1:-matrix4}" # matrix4 | transports8 | smoke
PORT="${PORT:-19443}"

mkdir -p "$OUT_DIR"

SRV_BIN="${SRV_BIN:-$OUT_DIR/aether-server}"
BENCH_BIN="${BENCH_BIN:-$OUT_DIR/seekbench}"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  echo "[build] compiling aether-server and seekbench from $(git -C "$REPO_ROOT" rev-parse --short HEAD)..."
  (cd "$REPO_ROOT" && "$GO_BIN" build -o "$SRV_BIN" ./cmd/aether-server)
  (cd "$REPO_ROOT" && "$GO_BIN" build -o "$BENCH_BIN" ./tools/seekbench)
fi

apply_netem() {
  local rate_mbit="$1"
  local one_way_ms="$2"
  local loss_pct="$3"
  local seed="$4"

  ip link set lo up
  ip link set dev lo mtu 1500
  tc qdisc del dev lo root 2>/dev/null || true
  tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0

  local loss_args=()
  if [[ "$loss_pct" != "0" && "$loss_pct" != "0.0" ]]; then
    loss_args=(loss "${loss_pct}%" seed "$seed")
  fi

  tc qdisc add dev lo parent 1:2 handle 20: netem delay "${one_way_ms}ms" rate "${rate_mbit}mbit" "${loss_args[@]}"
  tc qdisc add dev lo parent 1:3 handle 30: netem delay "${one_way_ms}ms" rate "${rate_mbit}mbit" "${loss_args[@]}"

  # Port-scoped u32 filters on fixed server port (19443): upstream echo/data remain 0ms / 0% loss.
  tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dport "$PORT" 0xffff flowid 1:2
  tc filter add dev lo protocol ip parent 1:0 prio 2 u32 match ip protocol 6 0xff match ip sport "$PORT" 0xffff flowid 1:3
}

run_cell_in_ns() {
  local rate_mbit="$1"
  local rtt_ms="$2"
  local loss_pct="$3"
  local seed="$4"
  shift 4
  local one_way_ms=$(( rtt_ms / 2 ))
  unshare -rn bash -c '
    set -euo pipefail
    rate="$1"; one_way="$2"; loss="$3"; seed="$4"; port="$5"; bench="$6"
    shift 6
    ip link set lo up
    ip link set dev lo mtu 1500
    tc qdisc del dev lo root 2>/dev/null || true
    tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    if [[ "$loss" != "0" && "$loss" != "0.0" ]]; then
      tc qdisc add dev lo parent 1:2 handle 20: netem delay "${one_way}ms" rate "${rate}mbit" loss "${loss}%" seed "$seed"
      tc qdisc add dev lo parent 1:3 handle 30: netem delay "${one_way}ms" rate "${rate}mbit" loss "${loss}%" seed "$seed"
    else
      tc qdisc add dev lo parent 1:2 handle 20: netem delay "${one_way}ms" rate "${rate}mbit"
      tc qdisc add dev lo parent 1:3 handle 30: netem delay "${one_way}ms" rate "${rate}mbit"
    fi
    tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dport "$port" 0xffff flowid 1:2
    tc filter add dev lo protocol ip parent 1:0 prio 2 u32 match ip protocol 6 0xff match ip sport "$port" 0xffff flowid 1:3
    exec "$bench" "$@"
  ' _ "$rate_mbit" "$one_way_ms" "$loss_pct" "$seed" "$PORT" "$BENCH_BIN" "$@"
}

if [[ "$MODE" == "smoke" ]]; then
  OUT_FILE="$OUT_DIR/smoke.jsonl"
  rm -f "$OUT_FILE"
  run_cell_in_ns 100 60 0 424242 \
    -server-bin "$SRV_BIN" -port "$PORT" -kind smoke -profile 100m_60ms \
    -rate 100 -rtt 60 -loss 0 -seed 424242 -rep 1 -order-idx 0 \
    -cell C0_BASE -lowat-kb 0 -iw10=false -transport spectra -carriers 1 \
    -seeks256 100 -seeks1m 100 -sim4 10 -seek-workers 4 -steady-sec 2.5 -out "$OUT_FILE"
  exit 0
fi

if [[ "$MODE" == "matrix4" ]]; then
  OUT_FILE="${OUT_FILE:-$OUT_DIR/raw_matrix4.jsonl}"
  PROFILES="${PROFILES:-100m_60ms:100:60 16m_40ms:16:40}"
  LOSSES="${LOSSES:-0 0.5 1 2}"
  TRANSPORTS="${TRANSPORTS:-spectra quanta}"
  SEEKS256="${SEEKS256:-100}"
  SEEKS1M="${SEEKS1M:-100}"
  SIM4="${SIM4:-10}"
  SEEK_WORKERS="${SEEK_WORKERS:-4}"
  STEADY_SEC="${STEADY_SEC:-5.0}"
  REPS="${REPS:-1 2}"

  for pspec in $PROFILES; do
    IFS=':' read -r pname prate prtt <<< "$pspec"
    for loss in $LOSSES; do
      for tr in $TRANSPORTS; do
        for rep in $REPS; do
          if [[ "$rep" == "1" ]]; then
            seed=424242
            cells=("C0_BASE:0:false" "C1_LOWAT:128:false" "C2_IW10:0:true" "C3_BOTH:128:true")
          else
            seed=848484
            cells=("C3_BOTH:128:true" "C2_IW10:0:true" "C1_LOWAT:128:false" "C0_BASE:0:false")
          fi
          oidx=0
          for cspec in "${cells[@]}"; do
            IFS=':' read -r cname lowat iw10 <<< "$cspec"
            run_cell_in_ns "$prate" "$prtt" "$loss" "$seed" \
              -server-bin "$SRV_BIN" -port "$PORT" -kind matrix4 -profile "$pname" \
              -rate "$prate" -rtt "$prtt" -loss "$loss" -seed "$seed" -rep "$rep" -order-idx "$oidx" \
              -cell "$cname" -lowat-kb "$lowat" -iw10="$iw10" -transport "$tr" -carriers 1 \
              -seeks256 "$SEEKS256" -seeks1m "$SEEKS1M" -sim4 "$SIM4" -seek-workers "$SEEK_WORKERS" \
              -steady-sec "$STEADY_SEC" -out "$OUT_FILE"
            oidx=$((oidx + 1))
          done
        done
      done
    done
  done
  exit 0
fi

if [[ "$MODE" == "transports8" ]]; then
  OUT_FILE="${OUT_FILE:-$OUT_DIR/raw_transports8.jsonl}"
  PROFILES="${PROFILES:-16m_40ms:16:40}"
  LOSSES="${LOSSES:-0 1}"
  STEADY_SEC="${STEADY_SEC:-5.0}"
  REPS="${REPS:-1 2}"
  # All 8 transports + spectra_split + h3_fallback (overrideable via TSPECS_OVERRIDE="tr:ncar ...")
  if [[ -n "${TSPECS_OVERRIDE:-}" ]]; then
    read -r -a TSPECS <<< "$TSPECS_OVERRIDE"
  else
    TSPECS=(
      "spectra:1"
      "spectra_split:1"
      "quanta:1"
      "strata:4"
      "phantom:3"
      "vortex:2"
      "helix:2"
      "ws:4"
      "h3_fallback:2"
    )
  fi
  for pspec in $PROFILES; do
    IFS=':' read -r pname prate prtt <<< "$pspec"
    for loss in $LOSSES; do
      for tspec in "${TSPECS[@]}"; do
        IFS=':' read -r tr ncar <<< "$tspec"
        for rep in $REPS; do
          if [[ "$rep" == "1" ]]; then
            seed=424242
            cells=("C0_BASE:0:false" "C1_LOWAT:128:false")
          else
            seed=848484
            cells=("C1_LOWAT:128:false" "C0_BASE:0:false")
          fi
          oidx=0
          for cspec in "${cells[@]}"; do
            IFS=':' read -r cname lowat iw10 <<< "$cspec"
            run_cell_in_ns "$prate" "$prtt" "$loss" "$seed" \
              -server-bin "$SRV_BIN" -port "$PORT" -kind transports8 -profile "$pname" \
              -rate "$prate" -rtt "$prtt" -loss "$loss" -seed "$seed" -rep "$rep" -order-idx "$oidx" \
              -cell "$cname" -lowat-kb "$lowat" -iw10="$iw10" -transport "$tr" -carriers "$ncar" \
              -seeks256 20 -seeks1m 10 -sim4 4 -seek-workers 2 -steady-sec "$STEADY_SEC" -out "$OUT_FILE"
            oidx=$((oidx + 1))
          done
        done
      done
    done
  done
  exit 0
fi

echo "Unknown mode: $MODE (use smoke | matrix4 | transports8)" >&2
exit 2
