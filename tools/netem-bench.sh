#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
ulimit -c 0

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=Mousse-netem-CA -keyout "$scratch/ca.key" -out "$scratch/ca.pem"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=localhost -keyout "$scratch/server.key" -out "$scratch/server.csr"
printf '%s\n' 'subjectAltName=IP:127.0.0.1' 'extendedKeyUsage=serverAuth' 'basicConstraints=CA:FALSE' > "$scratch/server.ext"
openssl x509 -req -in "$scratch/server.csr" -days 1 -CA "$scratch/ca.pem" \
    -CAkey "$scratch/ca.key" -set_serial 2 -extfile "$scratch/server.ext" \
    -outform DER -out "$scratch/server.der"
openssl pkcs8 -topk8 -nocrypt -in "$scratch/server.key" -outform DER -out "$scratch/server-key.der"
export SSL_CERT_FILE="$scratch/ca.pem" NETEM_CERT="$scratch/server.der" NETEM_KEY="$scratch/server-key.der"

cargo test --release --locked -p mousse-net-io --features quic --test netem \
    --no-run --message-format=json-render-diagnostics > "$scratch/build.json"
binary=$(python3 - "$scratch/build.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as messages:
    for line in messages:
        message = json.loads(line)
        if message.get("executable") and message["target"]["name"] == "netem":
            print(message["executable"])
            break
    else:
        raise SystemExit("netem binary missing")
PY
)

NETEM_TEST=${NETEM_TEST:-mux_transfer}
case "$NETEM_TEST" in
    mux_transfer) printf '%s\n' 'NETEM,rtt_ms,loss_pct,path,controller,trial,bytes,ttfb_ms,MB_per_s' ;;
    mux_connect) printf '%s\n' 'CONNECT,rtt_ms,loss_pct,path,trial,relay_ms,tcp_ms,candidates_ms,exchange_ms,reachability_ms,pings,dials,outer_lost_packets,outer_tls_ms,inner_tls_ms,hello_ms,proof_ms,authorized_warm_ms,request_ms,first_byte_warm_ms,first_byte_cold_ms' ;;
    *) printf 'Unknown NETEM_TEST %s\n' "$NETEM_TEST" >&2; exit 1 ;;
esac
for rtt in ${NETEM_RTTS:-0 40 100}; do
    for loss in ${NETEM_LOSSES:-0 1}; do
        seed=${NETEM_SEED:-$((41 + rtt / 20 + loss))}
        NETEM_RTT="$rtt" NETEM_LOSS="$loss" NETEM_SEED="$seed" unshare -rn sh -ec '
            ip link set lo mtu 1500 up
            if test "$2" = mux_connect; then ip address add 10.77.0.1/24 dev lo; fi
            ethtool -K lo tso off gso off gro off tx-udp-segmentation off
            tc qdisc add dev lo root netem limit 30000 delay "$((NETEM_RTT / 2))ms" \
                loss random "$NETEM_LOSS%" seed "$NETEM_SEED"
            "$1" --ignored --exact "$2" --nocapture
        ' netem "$binary" "$NETEM_TEST"
    done
done
