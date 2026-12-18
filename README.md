# TACMAIL

TACMAIL is a Go 1.27.5+ prototype for validating and delivering signed public
broadcast messages. It includes offline PKI validation, cryptographic suite
selection, a SQLite-backed processor, and a single-relay TLS SMTP path.

This repository is a software prototype, not a production communications
service. It includes a loopback-only local UI for verified public broadcasts,
but does not provide G2G anonymity, Mixnet routing, Dead Drops, traffic padding,
or a running public API. Do not send sensitive information through it.

## Checks

```sh
make lint
make test
make build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...
```

The public-broadcast-only network degradation exercise is documented in
[tests/resilience](./tests/resilience/README.md).

## Local interface

The node starts a PIN-protected interface on `http://127.0.0.1:8080`. Set
`TACMAIL_LOCAL_PIN` to a 6-12 digit PIN before running `go run ./cmd/node`.
The optional `TACMAIL_DB_DSN` setting defaults to `file:tacmail.db`.
The interface shows stored, verified public broadcasts and aggregate local
queue/quarantine counts. G2G sending, Mixnet routing, and cover traffic are not
implemented; the UI explicitly marks those functions unavailable. The optional
`TACMAIL_BUNDLE_PATH` setting defaults to `tacmail.resil`; an authenticated
local page can validate and store an encrypted `.resil` package with mode 0600.
Package import does not hot-reload identity or activate G2G services.

Headquarters can create an encrypted package with:

```sh
go run ./cmd/provision create --node-id gov-01 --cert user.crt --key user.key \
  --ca ca_chain.pem --crl offline_crls.pem --trust-store peers.json \
  --mixnet mixnodes.json --uplinks uplinks.json --min-suite v2-hybrid-pqc \
  --out gov-01.resil
```

The CLI reads its 6-12 digit package PIN without terminal echo, validates the
offline certificate chain and CRLs before encrypting, and refuses to overwrite
an existing output file.

## Project information site

The static project information page is in [`site/`](./site/). On pushes to
`main`, GitHub Actions publishes it to:

<https://william6789123.github.io/tacmail/>

In the repository settings, enable GitHub Pages with **GitHub Actions** as the
deployment source.

## Security boundaries

- X.509 certificate-chain and CRL validation must not be bypassed.
- Hybrid signatures require both classical and PQC verification.
- Logs must not contain secrets, plaintext payloads, or sensitive routing data.
- Untrusted SMTP/MIME input must be rejected or quarantined on parsing or
  verification failure.
