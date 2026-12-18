# TACMAIL

TACMAIL is a Go 1.27.5+ research prototype for validating signed public
broadcast messages and exercising an experimental private-relay path. The
prototype includes hybrid message sealing, fixed-size onion packets, batched
MixNode forwarding, SMTP/mTLS ingress and egress, remote Dead Drop delivery,
and `.resil v2` runtime activation.

This is not a production communications service. In particular, relay batches
are held in process memory and can be lost on restart; there is no cover-traffic
scheduler, durable forwarding guarantee, remote Dead Drop pull protocol, or
independently validated anonymity/GPA-resistance guarantee. Do not send
classified, sensitive, or personal information through it. The GitHub Pages
site is project information only; it does not deploy or operate node services.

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
`TACMAIL_DB_DSN` defaults to `file:tacmail.db`; `TACMAIL_BUNDLE_PATH` defaults
to `tacmail.resil`. An authenticated local page can import an encrypted
`.resil v2` package, validate it, store it with mode 0600, and activate the
experimental G2G queue and runtime. Activation requires a valid bundle and a
private SMTP ingress certificate configuration.

Configure ingress with `TACMAIL_RELAY_LISTEN`, `TACMAIL_RELAY_TLS_CERT`, and
`TACMAIL_RELAY_TLS_KEY`. `TACMAIL_RELAY_TLS_MODE` is `implicit` (default,
port 465) or `starttls` (port 587). Ingress enforces client certificate chain,
EmailProtection EKU, and CRL validation from the offline bundle. Protect the
bind address with host firewall policy; do not expose it to untrusted networks.
MixNode and Dead Drop entries need distinct SMTP envelope recipients; the
configured smart host must statically route each recipient to the corresponding
node's private SMTP ingress. Dead Drop entries also specify an
`smtps://host:465/...` endpoint. Remote Dead Drop packets are delivered through
configured uplinks and stored locally by the receiving node.

Headquarters can create an encrypted package with:

```sh
go run ./cmd/provision create --node-id gov-01 --cert user.crt --key user.key \
  --ca ca_chain.pem --crl offline_crls.pem --trust-store peers.json \
  --mixnet mixnodes.json --uplinks uplinks.json --min-suite v2-hybrid-pqc \
  --out gov-01.resil
```

The CLI reads its 6-12 digit package PIN without terminal echo, validates the
offline certificate chain and CRLs before encrypting, and refuses to overwrite
an existing output file. The Mixnet directory must use unique node addresses
and distinct SMTP recipients for all relay and Dead Drop entries. Each node's
generated Mixnet public key must be distributed to peer bundles.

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
