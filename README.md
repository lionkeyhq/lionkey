# LionKey — Credential Broker for AI Agents

**Let AI use your services without ever holding your keys.**

LionKey is a credential broker for AI agents. Agents request approved
actions; the broker performs the provider call and returns only the result.
Raw key values never enter files, command lines, logs, or the AI
conversation.

## Why

The moment an AI agent holds a raw API key, prompt injection, a leaked
transcript, or a careless `cat .env` can exfiltrate it. LionKey removes the
key from the agent entirely:

- **Catalog, not secrets** — a searchable catalog holds labels, purposes,
  endpoints, and allowed actions. No secret values.
- **Brokered calls** — the agent asks for an action on a label; LionKey
  decrypts briefly, calls the provider itself, and returns the result or a
  stable error code. Callers cannot supply their own URL, headers, or key.
- **Approval for sensitive actions** — passkey-verified approval cards gate
  the actions you mark sensitive.
- **Audit trail** — every use is recorded locally.

## Components in this repository

| Path | What it is |
|---|---|
| `src/lionkey/` | Python daemon core: vault (systemd-creds backed), catalog, broker, providers |
| `cloud/core/` | Go CLI client (`lionkey` command), including the MCP server entry point (`cmd/lionkey/mcp.go`), pairing ceremony, and recovery kit |
| `cloud/agent/` | Host agent that syncs approved material to a machine |
| `cloud/client/` | Enrollment / import / pull helpers |
| `npm/` | npm distribution shim and platform packages |
| `deploy/catalog.example.json` | Example catalog (labels and actions only, no secrets) |
| `docs/` | User-facing documentation |

The hosted control plane (web console, team approvals, multi-machine sync)
is a separate commercial service and is not part of this repository. The
security mechanisms themselves — broker, approval signing, local audit —
are all here.

## Quick start

> Distribution is being prepared. Until the first public release, build from
> source:

```sh
# Go client (includes MCP server)
cd cloud/core && go build ./cmd/lionkey

# Python daemon core
pip install -e .
lionkey catalog validate
```

See `docs/lionkey-quickstart-zh.md` for a walkthrough and
`docs/what-lionkey-protects.md` for the protection model.

## Security model

LionKey v1 trust boundary, stated plainly:

- **Protects against**: prompt-injection attempts to make an agent reveal
  keys, agents calling beyond their approved actions, credentials scattered
  across `.env` files / prompts / logs, and unrecorded key use.
- **Does not protect against**: root compromise of the host running the
  vault (v1 trusts same-host root; values are encrypted with
  `systemd-creds`), social engineering of the owner, or provider-side
  breaches.
- **Planned, not yet implemented**: off-host vault / KMS (v2), which moves
  the trust boundary off the agent's machine. Do not evaluate LionKey as if
  v2 already exists.

A full threat model is published alongside this project. LionKey has had an
internal security audit with remediations applied; we do not claim a
complete external security audit.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The license covers the code only. It does not grant rights to the LionKey
name or logo; forks must not present themselves as the official LionKey
service.
