# Real WebAuthn fixtures (staging)

`TestParseRegistrationRealFixture` (core/client/webauthn_corpus_test.go) parses every `*.json`
file in this folder with `client.ParseRegistration` and skips while the folder has none. The
synthetic corpus cannot prove that a real iPhone / iCloud Keychain registration (CBOR layout,
flags, `fmt: none`) is accepted, so capture one from staging after the first genesis.

## Capture (owner Mac, after `lionkey setup` on staging finished genesis)

The genesis ceremony row keeps the registration the page sent; the challenge is the
`registration_challenge` the computer generated (stored in `text`).

```sh
cd cloud/worker
npx wrangler d1 execute lionkey-staging --env staging --remote --json --command \
  "SELECT id, text AS challenge, credential_id, attestation_object, client_data_json FROM v3_ceremonies WHERE kind = 'genesis' AND state = 'done' ORDER BY created_at DESC LIMIT 1"
```

Write one file per capture, for example `iphone-icloud-2026-11.json`:

```json
{
  "name": "iphone-icloud-2026-11",
  "kind": "registration",
  "rp_id": "staging-app.lionkey.com.tw",
  "origin": "https://staging-app.lionkey.com.tw",
  "challenge": "<challenge column>",
  "credential_id": "<credential_id column>",
  "attestation_object": "<attestation_object column>",
  "client_data_json": "<client_data_json column>",
  "go_ok": true
}
```

These values are public (a public key and signed client data, no secret), so they may be
committed. Then run `go test -mod=vendor ./client/ -run TestParseRegistrationRealFixture`
(through cx-build). A failure here means the real authenticator output differs from the
synthetic corpus: fix the parser, do not edit the fixture.

An approval assertion can be captured the same way from `v3_approvals` (`text`,
`credential_id`, `authenticator_data`, `client_data_json`, `signature`) plus the passkey's
COSE key from the genesis log entry (`passkeys[0].cose` in `v3_log` seq 0) for a future
`TestVerifyAssertionRealFixture`.
