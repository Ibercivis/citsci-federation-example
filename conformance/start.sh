#!/usr/bin/env bash
# Starts the example for the Conformance Suite, and returns once it answers.
# The suite's Action runs this script after the Broker is up. The Action gives
# it the folder of the Broker's certificate authority as CONFORMANCE_CA, and
# the example's addresses as CONFORMANCE_CANDIDATE_BASE_URL and
# CONFORMANCE_CANDIDATE_REDIRECT_URI.
#
# The example keeps running after this script returns. Its log is in
# conformance-results/example.log, and its process id in
# conformance-results/example.pid.
set -euo pipefail
cd "$(dirname "$0")/.."

ca=${CONFORMANCE_CA:?name the folder that holds bundle.crt, the certificate authority of the Broker}
export EXAMPLE_BASE_URL=${CONFORMANCE_CANDIDATE_BASE_URL:?give the example base address}
export EXAMPLE_REDIRECT_URI=${CONFORMANCE_CANDIDATE_REDIRECT_URI:?give the example callback}
# The bundle, not root.crt alone: the Broker's own certificate authority, after
# the public ones.
export EXAMPLE_CA_FILE=$ca/bundle.crt

mkdir -p conformance-results
if curl -s --max-time 5 -o /dev/null "$EXAMPLE_BASE_URL/"; then
  echo "Something already answers at $EXAMPLE_BASE_URL. Stop it first." >&2
  exit 1
fi
go build -o citsci-federation-example .
./citsci-federation-example > conformance-results/example.log 2>&1 &
pid=$!
echo "$pid" > conformance-results/example.pid

require_running() {
  if ! kill -0 "$pid" 2> /dev/null; then
    echo "The example stopped:" >&2
    cat conformance-results/example.log >&2
    exit 1
  fi
}

# Thirty seconds by the clock, and five seconds at most for each try.
deadline=$((SECONDS + 30))
while ((SECONDS < deadline)); do
  require_running
  if curl -sf --max-time 5 -o /dev/null "$EXAMPLE_BASE_URL/"; then
    require_running
    exit 0
  fi
  sleep 1
done
echo "The example did not answer at $EXAMPLE_BASE_URL within 30 seconds." >&2
cat conformance-results/example.log >&2
exit 1
