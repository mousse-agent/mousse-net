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
    --no-run --message-format=json > "$scratch/build.json"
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

printf '%s\n' 'NETEM,rtt_ms,loss_pct,path,controller,trial,bytes,ttfb_ms,MB_per_s'
for rtt in ${NETEM_RTTS:-0 40 100}; do
    for loss in ${NETEM_LOSSES:-0 1}; do
        NETEM_RTT="$rtt" NETEM_LOSS="$loss" unshare -rn sh -ec '
            ip link set lo mtu 1500 up
            ethtool -K lo tso off gso off gro off tx-udp-segmentation off
            tc qdisc add dev lo root netem limit 30000 delay "$((NETEM_RTT / 2))ms" \
                loss random "$NETEM_LOSS%" seed "$((41 + NETEM_RTT / 20 + NETEM_LOSS))"
            "$1" --ignored --exact mux_transfer --nocapture
        ' netem "$binary"
    done
done
