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

Start the local control center with:

```sh
go run ./cmd/node
```

It listens only on `http://127.0.0.1:8080`. `TACMAIL_DB_DSN` defaults to
`file:tacmail.db`; `TACMAIL_BUNDLE_PATH` defaults to `tacmail.resil`. On first
use, open the URL and create the single local administrator account. Use a
unique password of at least 12 characters; there is no default account or
default password. Login attempts are temporarily locked after five failures.
There is currently no password-reset flow: keep the administrator password
safe, because it also protects the encrypted mailbox settings.

The **身分包設定** page has two flows:

1. If no `.resil v2` file exists, upload the encrypted package and enter its
   6-12 digit bundle PIN. The encrypted file is stored with mode `0600`.
2. If the file already exists (including after a restart), enter its PIN on
   the Web page to unlock and activate it. The PIN is not saved. The node no
   longer prompts for the bundle PIN in the terminal.

After activation, open **信箱通道** and add one to five ordered mail accounts.
Use the provider's SMTP/IMAP hosts, an App Password, port `465` with Implicit
TLS or `587` with STARTTLS for SMTP, and port `993` with TLS for IMAP. Choose
the mailbox folder to poll (normally `INBOX`). Saving settings requires the
local administrator password; App Passwords are encrypted in SQLite with a
key derived from that password and are not rendered back into the form or
written to logs. On restart, log in to unlock and resume the saved mailbox
workers.

Use **寄送 … 自我測試郵件** to queue a Hybrid-signed S/MIME test announcement
to that account's own address. The sender applies ordered SMTP failover and
the IMAP poller verifies the returned message before reporting it received;
**立即檢查收件** triggers a poll without waiting for the background interval.
The test message is kept out of the official policy-announcement list. Real
providers may place self-addressed mail in a different folder or apply their
own filtering, so verify the provider's Sent/Inbox rules if the local status
remains at "waiting for IMAP". The integration suite uses a local mock and
never contacts Gmail, Outlook, or an agency mail server.

The default G2G route is Mixnet/private relay and does not use the configured
Gmail/Outlook mailbox accounts. In **信箱通道**, the local operator can select
external-mail G2G instead; that option requires an explicit metadata
acknowledgement and is not anonymous. CMS/S/MIME adds content protection, not
metadata hiding. The mode selector displays the active route on the G2G page.
Do not send classified, sensitive, or personal information through this
prototype.

SMTP/mTLS ingress is optional for mailbox-only testing. To receive private
Mixnet relay packets, set `TACMAIL_RELAY_LISTEN`,
`TACMAIL_RELAY_TLS_CERT`, and `TACMAIL_RELAY_TLS_KEY` before starting the
node. `TACMAIL_RELAY_TLS_MODE` is `implicit` (default, port 465) or `starttls`
(port 587). Ingress enforces client certificate chain, EmailProtection EKU,
and CRL validation from the offline bundle. Protect the bind address with
host firewall policy; do not expose it to untrusted networks.
MixNode and Dead Drop entries need distinct SMTP envelope recipients; the
configured smart host must statically route each recipient to the corresponding
node's private SMTP ingress. Dead Drop entries also specify an
`smtps://host:465/...` endpoint. Remote Dead Drop packets are delivered through
configured uplinks and stored locally by the receiving node.

## Mailbox channel

`internal/mailclient` provides ordered multi-account SMTP failover, persistent
daily send quotas (when configured with the storage quota store), an outbox
sender, and an IMAP UID poller. SMTP is restricted to port 465 implicit TLS or
port 587 STARTTLS; IMAP connections always use TLS. Account app passwords stay
in encrypted local configuration at rest and are redacted from account
formatting. The node runtime starts and supervises the sender and poller after
the local operator unlocks the saved configuration.

Mailbox delivery is a separate `outbox_queue` channel and does not consume the
Mixnet relay queue. The Web control center provides per-channel selections:

- **G2G** defaults to Hybrid PQC over Mixnet/private relay. External-mail G2G
  can be selected with either the Hybrid-protected packet alone or an
  additional CMS/S/MIME `enveloped-data` wrapper (AES-256-GCM and RSA-OAEP).
  CMS requires RSA recipient certificates; certificate chains and CRLs are
  validated before encryption/decryption.
- **Public Broadcast** uses Hybrid PQC clear-signed S/MIME. Classical v1 is
  rejected because the current bundle policy requires v2; public broadcasts
  are not encrypted with recipient-specific CMS.

When external-mail G2G is selected, the email provider can see the sender and
recipient mailbox addresses, account identity, timing, and other transport
metadata. No S/MIME setting can hide those fields from a provider that handles
the email. Mixnet mode avoids these configured commercial mailbox accounts,
but does not promise zero metadata to every relay or network observer.
Configure all channel choices in the authenticated local Web control center;
the CLI does not accept mailbox credentials.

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
