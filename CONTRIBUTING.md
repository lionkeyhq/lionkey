# Contributing to LionKey

Thanks for considering a contribution. LionKey is security software; the bar
for changes that touch credential handling is deliberately high, and review
may be slower than in typical projects. That is a feature.

## Developer Certificate of Origin (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/)
instead of a CLA. Every commit must carry a sign-off line:

```
Signed-off-by: Your Name <your@email.example>
```

Add it automatically with `git commit -s`. By signing off you certify that
you wrote the contribution or have the right to submit it under the
project's Apache-2.0 license.

## Ground rules

- **Never commit real credentials** — not in code, tests, fixtures, or
  issues. Test fixtures must use obviously synthetic values. CI runs secret
  scanning; a hit blocks the merge until explained.
- **Security-sensitive changes need a rationale.** Anything touching the
  vault, broker authorization, approval signing, pairing ceremony, or
  recovery flow must explain in the PR description what attack it does or
  does not affect. Changes that widen what an agent can do require explicit
  maintainer approval.
- **Connectors are security decisions.** A connector's allowed-action list
  defines what an agent may do with someone's key. New connectors or new
  actions must justify each action, default to read-only where possible,
  and never accept caller-supplied URLs, headers, or keys.
- **No silent weakening.** Do not remove or bypass approval checks, audit
  logging, or leak-blocking to make tests pass.

## Development

```sh
# Python daemon core
pip install -e .[test]
pytest -q

# Go client
cd cloud/core && go test ./...
```

## Reporting bugs

Use GitHub issues for ordinary bugs. For anything security-relevant, follow
[SECURITY.md](SECURITY.md) instead — do not open a public issue.
