# Security and anonymity requirements

- Never skip X.509 certificate-chain validation, CRL checks, or hybrid-PQC
  double-signature verification.
- Never log private keys, seeds, PINs, plaintext content, or the real sender /
  recipient mapping for a G2G anonymous track.
- Keep the project statically compilable with `CGO_ENABLED=0`.
- Treat all external SMTP and MIME input as untrusted. Parsing or signature
  verification failures must be routed to Quarantine; they must not be silently
  accepted or discarded.
