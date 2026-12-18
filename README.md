# TACMAIL

TACMAIL is a Go 1.25.10+ prototype for validating and delivering signed public
broadcast messages. It includes offline PKI validation, cryptographic suite
selection, a SQLite-backed processor, and a single-relay TLS SMTP path.

This repository is a software prototype, not a production communications
service. It does not provide G2G anonymity, Mixnet routing, Dead Drops, traffic
padding, or a running public API. Do not send sensitive information through it.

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
