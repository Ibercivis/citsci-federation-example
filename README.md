# Citizen Science Federation example

A small web application in Go that signs in with an Ibercivis account, and passes the
[Conformance Suite](https://github.com/Ibercivis/citsci-federation/tree/main/conformance) of
`Ibercivis/citsci-federation` in its own CI. It shows that a stack outside the Ibercivis
applications can adopt the suite. Copy what you need from it.

No Ibercivis application uses its stack. It signs in through
[`coreos/go-oidc`](https://github.com/coreos/go-oidc) and
[`golang.org/x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2), and keeps its sessions on its own
server.

## What it does

- **Signs in** with the authorization code flow, PKCE S256, `state` and a `nonce`. It asks for the
  scopes `openid email` and nothing else. `go-oidc` verifies the ID token. The application then
  compares the nonce itself, because `go-oidc` does not.
- **Shows the account identifier**, which is the `sub` of the ID token, at `/account`.
- **Keeps no token in the browser.** The browser gets only a session cookie. The session ends 10
  hours after the sign-in, the longest that the Broker's own session can last.
- **Signs out** at `/sign-out`. It ends its own session first, and then sends the browser to the
  Broker with `id_token_hint`. The Broker then signs the Person out without asking, and sends the
  browser back to the base address.

Configuration comes from the environment. Every default is a development constant of the Broker
that the suite starts:

| Variable | Default |
| --- | --- |
| `EXAMPLE_ISSUER` | `https://broker.localtest.me:8443/realms/citsci` |
| `EXAMPLE_CLIENT_ID` | `candidate-confidential` |
| `EXAMPLE_CLIENT_SECRET` | `candidate-confidential-development-secret` |
| `EXAMPLE_BASE_URL` | `http://localhost:3050` |
| `EXAMPLE_REDIRECT_URI` | the base address, then `/callback` |
| `EXAMPLE_CA_FILE` | none: the system's certificate authorities |

## How it passes the Conformance Suite

`.github/workflows/conformance-suite.yml` runs the suite's Action at one pinned release. The
example has no client of its own in the Broker, so it signs in through the generic client
`candidate-confidential` and gives the Action its addresses: `candidate-base-url` and
`candidate-redirect-uri`. Both are exact addresses: the suite refuses a pattern.

- `conformance/descriptor.ts` tells the suite where to press, and what the example has. The
  example has no accounts of its own, no way in to close, and no mobile app. So the descriptor
  declares those three parts absent, with a reason for each.
- `conformance/start.sh` builds and starts the example once the Broker is up. The Action gives
  it the Broker's certificate authority and the two addresses.
- The suite runs once, with `switch: open`. The example has no switch to close, so a second run
  with `switch: closed` would check the same things again.

The descriptor imports `#conformance-suite`, which resolves only inside the suite's runner. No
editor or `tsc` here can check its types. Its source is
[`tests/e2e/descriptor.ts`](https://github.com/Ibercivis/citsci-federation/blob/main/tests/e2e/descriptor.ts).

## Run it

Tests, which need no Broker:

    go test ./...

The Conformance Suite, on Linux, as CI runs it. Fetch the `compose.yaml` of a release, start the
Broker with it, start the example, then run the suite:

    release=$(grep -o 'conformance-v[0-9.]*' .github/workflows/conformance-suite.yml | head -n 1)
    mkdir -p conformance-run
    curl -fsSL -o conformance-run/compose.yaml \
      "https://github.com/Ibercivis/citsci-federation/releases/download/$release/compose.yaml"
    export COMPOSE_FILE=$PWD/conformance-run/compose.yaml
    export CONFORMANCE_CA=$PWD/conformance-ca
    export CONFORMANCE_RESULTS=$PWD/conformance-results
    export CONFORMANCE_DESCRIPTOR=$PWD/conformance/descriptor.ts
    export CONFORMANCE_CANDIDATE_BASE_URL=http://localhost:3050
    export CONFORMANCE_CANDIDATE_REDIRECT_URI=http://localhost:3050/callback
    mkdir -p "$CONFORMANCE_CA" "$CONFORMANCE_RESULTS"
    docker compose up --detach --wait
    ./conformance/start.sh
    docker compose run --rm runner
    kill "$(cat conformance-results/example.pid)"
    docker compose down --volumes

The suite's runner is on the host network of Docker. On Docker Desktop, that network is not the
network of your computer, so the runner cannot reach an example started there by `start.sh`. On
macOS or Windows, run the example in a container on the host network instead:

    GOOS=linux go build -o citsci-federation-example .
    docker run --rm -d --name example --network host \
      -v "$PWD:/src:ro" -v "$CONFORMANCE_CA:/ca:ro" -w /src \
      -e EXAMPLE_CA_FILE=/ca/bundle.crt \
      debian:stable-slim ./citsci-federation-example
    docker compose run --rm runner
    docker stop example
    docker compose down --volumes
