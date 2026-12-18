# Public broadcast resilience exercise

Run the manual exercise with:

```sh
docker compose -f tests/resilience/docker-compose.yml up --build --abort-on-container-exit --exit-code-from resilience
```

The test sends only `public_broadcast` messages through one local SMTP relay. Toxiproxy applies a 30% loss rate to 30% of streams and 500 ms latency to 10% of streams; the test also deliberately disables and re-enables the relay to model an outage. A test-only retry loop retries failed sends; this does not assert that the application has an automatic outbox worker. The test verifies that 20 unique messages are eventually stored once each and that a duplicate message is not stored twice.

This exercise does not implement or test G2G anonymity, Mixnet relays, Dead Drops, traffic padding, source concealment, or a fixed packet-size guarantee.
