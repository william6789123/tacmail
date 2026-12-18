## Change summary

<!-- Describe the change and its user-visible effect. -->

## Security and handling checklist

- [ ] Crypto-suite policy is enforced; no downgrade path was introduced.
- [ ] Where hybrid signatures are used, both classical and PQC signatures are verified.
- [ ] Logs and errors do not expose private keys, seeds, PINs, credentials, plaintext payloads, or sensitive routing data.
- [ ] SMTP headers contain only intended public-broadcast metadata and follow the documented RFC format. This is not a claim of G2G anonymity or header scrubbing.
- [ ] Untrusted input is validated; verification or parsing failures are quarantined or explicitly rejected.
- [ ] No unsupported G2G anonymity, Mixnet, or Dead Drop behavior is implied.

## Test evidence

<!-- List commands run and summarize their results. -->

- [ ] `go vet ./...`
- [ ] `go test -race ./...`
- [ ] `CGO_ENABLED=0 go build ./...`
- [ ] Other:
