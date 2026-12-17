#!/usr/bin/env bash
set -euo pipefail

# Reproducible unprivileged Linux tc netem benchmark runner for AetherVPN.
# - Generates an expected run manifest (manifest.json) BEFORE starting runs.
# - Re-applies tc qdisc with the exact same netem seed before EVERY cell so C0..C3
#   experience matched packet-loss sequences under alternating execution order.
# - Shapes TCP port ($PORT) for TCP/H2/WS transports and UDP port ($UDP_PORT) for
#   native HTTP/3 transports (h3_native, spectra_h3, quanta_h3), verifying packet
#   traversal via tc -s qdisc counters.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GO_BIN="${GO_BIN:-$(command -v go || echo /home/nyan/.local/go/bin/go)}"
OUT_DIR="${OUT_DIR:-/tmp/aether-seekbench-out}"
MODE="${1:-matrix4}" # matrix4 | transports8 | smoke | h3smoke
PORT="${PORT:-19443}"
UDP_PORT="${UDP_PORT:-19444}"
BUILD_SHA_RAW="$(git -C "$REPO_ROOT" rev-parse HEAD)"
if [[ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]]; then
  BUILD_SHA_RAW="${BUILD_SHA_RAW}-dirty"
fi
BUILD_SHA="${BUILD_SHA:-$BUILD_SHA_RAW}"

mkdir -p "$OUT_DIR"

SRV_BIN="${SRV_BIN:-$OUT_DIR/aether-server}"
BENCH_BIN="${BENCH_BIN:-$OUT_DIR/seekbench}"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  echo "[build] compiling aether-server and seekbench from ${BUILD_SHA:0:7}..."
  (cd "$REPO_ROOT" && "$GO_BIN" build -o "$SRV_BIN" ./cmd/aether-server)
  (cd "$REPO_ROOT" && "$GO_BIN" build -o "$BENCH_BIN" ./tools/seekbench)
fi

run_cell_in_ns() {
  local shape_proto="$1" # tcp | udp
  local rate_mbit="$2"
  local rtt_ms="$3"
  local loss_pct="$4"
  local seed="$5"
  shift 5
  local one_way_ms=$(( rtt_ms / 2 ))
  local shape_port="$PORT"
  local ip_proto="6"
  if [[ "$shape_proto" == "udp" ]]; then
    shape_port="$UDP_PORT"
    ip_proto="17"
  fi
  unshare -rn bash -c '
    set -euo pipefail
    rate="$1"; one_way="$2"; loss="$3"; seed="$4"; ip_proto="$5"; shape_port="$6"; bench="$7"
    shift 7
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
    tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip protocol "$ip_proto" 0xff match ip dport "$shape_port" 0xffff flowid 1:2
    tc filter add dev lo protocol ip parent 1:0 prio 2 u32 match ip protocol "$ip_proto" 0xff match ip sport "$shape_port" 0xffff flowid 1:3
    exec "$bench" "$@"
  ' _ "$rate_mbit" "$one_way_ms" "$loss_pct" "$seed" "$ip_proto" "$shape_port" "$BENCH_BIN" "$@"
}

shape_proto_for() {
  case "$1" in
    h3_native|spectra_h3|quanta_h3) echo "udp" ;;
    *) echo "tcp" ;;
  esac
}

expected_proto_for() {
  case "$1" in
    h3_native|spectra_h3|quanta_h3) echo "HTTP/3.0" ;;
    *) echo "" ;;
  esac
}

if [[ "$MODE" == "smoke" ]]; then
  OUT_FILE="$OUT_DIR/smoke.jsonl"
  rm -f "$OUT_FILE"
  run_cell_in_ns tcp 100 60 0 424242 \
    -server-bin "$SRV_BIN" -build-sha "$BUILD_SHA" -port "$PORT" -udp-port "$UDP_PORT" \
    -kind smoke -profile 100m_60ms -rate 100 -rtt 60 -loss 0 -seed 424242 -rep 1 -order-idx 0 \
    -cell C0_BASE -lowat-kb 0 -iw10=false -transport spectra -carriers 1 \
    -seeks256 20 -seeks1m 10 -sim4 4 -seek-workers 4 -steady-sec 2.5 -out "$OUT_FILE"
  exit 0
fi

if [[ "$MODE" == "h3smoke" ]]; then
  OUT_FILE="$OUT_DIR/h3smoke.jsonl"
  rm -f "$OUT_FILE"
  for tr in spectra_h3 quanta_h3 h3_native; do
    run_cell_in_ns udp 16 40 1 424242 \
      -server-bin "$SRV_BIN" -build-sha "$BUILD_SHA" -port "$PORT" -udp-port "$UDP_PORT" \
      -kind h3smoke -profile 16m_40ms -rate 16 -rtt 40 -loss 1 -seed 424242 -rep 1 -order-idx 0 \
      -cell C0_BASE -lowat-kb 0 -iw10=false -transport "$tr" -expected-proto "HTTP/3.0" -carriers 1 \
      -seeks256 4 -seeks1m 2 -sim4 1 -seek-workers 2 -steady-sec 2.0 -out "$OUT_FILE"
  done
  exit 0
fi

if [[ "$MODE" == "matrix4" ]]; then
  OUT_FILE="${OUT_FILE:-$OUT_DIR/raw_matrix4.jsonl}"
  rm -f "$OUT_FILE"
  MANIFEST_FILE="${MANIFEST_FILE:-$OUT_DIR/manifest_matrix4.json}"
  PROFILES="${PROFILES:-100m_60ms:100:60 16m_40ms:16:40}"
  LOSSES="${LOSSES:-0 0.5 1 2}"
  TRANSPORTS="${TRANSPORTS:-spectra quanta}"
  SEEKS256="${SEEKS256:-100}"
  SEEKS1M="${SEEKS1M:-100}"
  SIM4="${SIM4:-10}"
  SEEK_WORKERS="${SEEK_WORKERS:-4}"
  STEADY_SEC="${STEADY_SEC:-5.0}"
  REPS="${REPS:-1 2}"

  # Emit expected manifest before starting runs so incomplete results fail closed.
  python3 - "$MANIFEST_FILE" "$BUILD_SHA" "$PROFILES" "$LOSSES" "$TRANSPORTS" "$REPS" "$SEEKS256" "$SEEKS1M" <<'PY'
import json, sys
mpath, sha, profiles, losses, transports, reps, s256, s1m = sys.argv[1:]
runs = []
for pspec in profiles.split():
    pname, prate, prtt = pspec.split(':')
    for loss in losses.split():
        for tr in transports.split():
            for rep in reps.split():
                seed = 424242 if rep == "1" else 848484
                cells = ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH") if rep == "1" else ("C3_BOTH", "C2_IW10", "C1_LOWAT", "C0_BASE")
                for oidx, c in enumerate(cells):
                    runs.append({
                        "kind": "matrix4",
                        "profile": pname,
                        "rate_mbps": int(prate),
                        "rtt_ms": int(prtt),
                        "loss_pct": float(loss),
                        "transport": tr,
                        "carriers": 1,
                        "rep": int(rep),
                        "seed": seed,
                        "order_idx": oidx,
                        "cell": c,
                        "expected_lowat_kb": 128 if c in ("C1_LOWAT", "C3_BOTH") else 0,
                        "expected_proto": "HTTP/3.0" if tr in ("h3_native", "spectra_h3", "quanta_h3") else "",
                        "require_shaped_packets": True,
                        "min_seeks256": int(s256),
                        "min_seeks1m": int(s1m),
                        "min_dl_rpcs": 5,
                        "min_ul_rpcs": 5,
                        "expected_ul_startup_attempts": 5,
                    })
with open(mpath, "w") as f:
    json.dump({"build_sha": sha, "require_both": False, "runs": runs}, f, indent=2)
PY

  for pspec in $PROFILES; do
    IFS=':' read -r pname prate prtt <<< "$pspec"
    for loss in $LOSSES; do
      for tr in $TRANSPORTS; do
        sproto="$(shape_proto_for "$tr")"
        eproto="$(expected_proto_for "$tr")"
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
            run_cell_in_ns "$sproto" "$prate" "$prtt" "$loss" "$seed" \
              -server-bin "$SRV_BIN" -build-sha "$BUILD_SHA" -port "$PORT" -udp-port "$UDP_PORT" \
              -kind matrix4 -profile "$pname" -rate "$prate" -rtt "$prtt" -loss "$loss" \
              -seed "$seed" -rep "$rep" -order-idx "$oidx" -cell "$cname" -lowat-kb "$lowat" \
              -iw10="$iw10" -transport "$tr" -expected-proto "$eproto" -carriers 1 \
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
  rm -f "$OUT_FILE"
  MANIFEST_FILE="${MANIFEST_FILE:-$OUT_DIR/manifest_transports8.json}"
  PROFILES="${PROFILES:-16m_40ms:16:40}"
  LOSSES="${LOSSES:-0 1}"
  STEADY_SEC="${STEADY_SEC:-5.0}"
  REPS="${REPS:-1 2}"
  # All 8 transports + spectra_split + native UDP H3 + TCP h3_fallback
  if [[ -n "${TSPECS_OVERRIDE:-}" ]]; then
    read -r -a TSPECS <<< "$TSPECS_OVERRIDE"
  else
    TSPECS=(
      "spectra:1"
      "spectra_split:1"
      "quanta:1"
      "spectra_h3:1"
      "h3_native:1"
      "strata:4"
      "phantom:3"
      "vortex:2"
      "helix:2"
      "ws:4"
      "h3_fallback:2"
    )
  fi

  TSPEC_STR="${TSPECS[*]}"
  python3 - "$MANIFEST_FILE" "$BUILD_SHA" "$PROFILES" "$LOSSES" "$TSPEC_STR" "$REPS" <<'PY'
import json, sys
mpath, sha, profiles, losses, tspecs, reps = sys.argv[1:]
runs = []
for pspec in profiles.split():
    pname, prate, prtt = pspec.split(':')
    for loss in losses.split():
        for tspec in tspecs.split():
            tr, ncar = tspec.split(':')
            for rep in reps.split():
                seed = 424242 if rep == "1" else 848484
                cells = ("C0_BASE", "C1_LOWAT", "C2_IW10", "C3_BOTH") if rep == "1" else ("C3_BOTH", "C2_IW10", "C1_LOWAT", "C0_BASE")
                for oidx, c in enumerate(cells):
                    runs.append({
                        "kind": "transports8",
                        "profile": pname,
                        "rate_mbps": int(prate),
                        "rtt_ms": int(prtt),
                        "loss_pct": float(loss),
                        "transport": tr,
                        "carriers": int(ncar),
                        "rep": int(rep),
                        "seed": seed,
                        "order_idx": oidx,
                        "cell": c,
                        "expected_lowat_kb": 128 if c in ("C1_LOWAT", "C3_BOTH") else 0,
                        "expected_proto": "HTTP/3.0" if tr in ("h3_native", "spectra_h3", "quanta_h3") else "",
                        "require_shaped_packets": True,
                        "min_seeks256": 20,
                        "min_seeks1m": 10,
                        "min_dl_rpcs": 5,
                        "min_ul_rpcs": 5,
                        "expected_ul_startup_attempts": 5,
                    })
with open(mpath, "w") as f:
    json.dump({"build_sha": sha, "require_both": False, "runs": runs}, f, indent=2)
PY

  for pspec in $PROFILES; do
    IFS=':' read -r pname prate prtt <<< "$pspec"
    for loss in $LOSSES; do
      for tspec in "${TSPECS[@]}"; do
        IFS=':' read -r tr ncar <<< "$tspec"
        sproto="$(shape_proto_for "$tr")"
        eproto="$(expected_proto_for "$tr")"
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
            run_cell_in_ns "$sproto" "$prate" "$prtt" "$loss" "$seed" \
              -server-bin "$SRV_BIN" -build-sha "$BUILD_SHA" -port "$PORT" -udp-port "$UDP_PORT" \
              -kind transports8 -profile "$pname" -rate "$prate" -rtt "$prtt" -loss "$loss" \
              -seed "$seed" -rep "$rep" -order-idx "$oidx" -cell "$cname" -lowat-kb "$lowat" \
              -iw10="$iw10" -transport "$tr" -expected-proto "$eproto" -carriers "$ncar" \
              -seeks256 20 -seeks1m 10 -sim4 4 -seek-workers 2 -steady-sec "$STEADY_SEC" -out "$OUT_FILE"
            oidx=$((oidx + 1))
          done
        done
      done
    done
  done
  exit 0
fi

echo "Unknown mode: $MODE (use smoke | h3smoke | matrix4 | transports8)" >&2
exit 2
