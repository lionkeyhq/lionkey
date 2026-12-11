# LionKey agent quickstart — for the AI setting it up, not the owner

> Status: draft, 2026-12-10. Written for the public repo (`lionkeyhq/lionkey`).
> Everything here is verified against the running production system
> except where marked "not yet verified" or "planned".

## The one idea

A normal person will not read your docs. They will tell their AI
"set up LionKey for me" and expect it done. So this document is written
for you, the AI. The owner has exactly one job in the whole flow:
press Face ID / Touch ID once, on their own device, when you tell them
to. Everything else is yours.

## What LionKey is

A credential broker. The owner keeps keys in an encrypted vault; you
ask the broker to perform an approved action on a labelled credential;
the broker calls the provider and returns only the result. You never
see, hold, or print a key value. If you find yourself holding a value,
stop — you have left the intended path.

## Rules

1. **Never ask the owner to paste a key into chat.** A pasted key
   enters the transcript, logs, and possibly training data. That is
   the exact failure LionKey exists to eliminate.
2. **Never print, log, repeat, or store a credential value.**
3. **Never run genesis or recovery for the owner.** Those ceremonies
   prove the owner's identity and must be done by the owner, on their
   device, with their biometric. You prepare everything around them;
   you do not perform them.
4. **Never retry a consumed or expired code.** Genesis codes are
   single-use. A failed attempt consumes the code; get a fresh one
   before any retry.
5. **If a label is marked not usable by AI, stop and ask the owner.**
   Do not hunt for a copy of the key in `.env` files, shell history,
   or anywhere else. A visible-but-unusable label is intentional: it
   tells you to ask instead of digging.

## Step 0 — Install

Distribution is being prepared; until the first public release, build
from source:

```sh
# Go client (includes the MCP server entry point, cmd/lionkey/mcp.go)
cd cloud/core && go build ./cmd/lionkey

# Python daemon core
pip install -e .
lionkey catalog validate
```

(Repo root files: README, LICENSE (Apache-2.0), NOTICE, SECURITY.md,
CONTRIBUTING.md. Only one provider is implemented today — Supabase.
Do not tell the owner that GitHub, AWS, OpenAI, Stripe, or SSH
connectors exist; they do not yet.)

## Step 1 — Genesis: open the owner's vault

This is a one-time ceremony. The owner must be present and
uninterrupted for about 3 minutes.

1. Obtain a fresh genesis code from the owner (they generate it on
   the server; you never see its value in chat).
2. Run setup with the code file:
   `lionkey setup --genesis-code-file <path-to-code-file>`
3. **Timing — the part that fails most often:**
   - The ceremony window is **10 minutes** from setup start.
   - Once the biometric prompt appears, the owner has **2 minutes**
     to complete it.
   - As soon as the terminal prints the QR code and URL, **immediately**
     ask the owner to complete it. Do not do other work first. A
     window that expires while the owner is busy elsewhere is the
     single most common failure, and it consumes the code.
4. The owner completes it one of three ways (all lead to the same
   place; offer them in this order):
   - **Browser page (easiest):** the setup opens the page
     automatically. The owner clicks the create button and completes
     Face ID / Touch ID on that same device. No scanning needed.
   - **QR code:** bright-white QR printed in the terminal, for the
     owner's phone.
   - **Copy link:** a link printed before and after the QR, pasteable
     into the phone's browser.
5. **Success criteria — all must be true:**
   - The web page says setup is complete.
   - The terminal prints that establishment finished.
   - `lionkey` server state shows the vault initialized.
   If any one is missing, it is not done. A common near-miss: the
   passkey was created on the device but the ceremony expired before
   the server received the registration. In that case the device holds
   an orphan passkey; the owner deletes it from their Passwords app
   and the ceremony is run again with a fresh code. (Genesis now
   overwrites a previous passkey instead of refusing — but only a
   fresh code can start a new ceremony.)

## Step 2 — Recovery: make the vault survivable

Do this right after genesis, while the owner is still with you.

- The recovery kit is the last-resort path for "the owner's account
  is gone too" — passkey sync covers a lost phone, the recovery kit
  covers a lost account. Biometrics cannot substitute for it: Face ID
  unlocks a key that exists; it cannot recreate one that is gone.
- The owner runs `lionkey recovery-kit` on their machine and follows
  the prompts. **Registration is not complete when the card file is
  created.** The owner must also approve it from their phone (open
  the link the terminal prints, approve with passkey) until the
  terminal prints that the recovery code has been created. Verify
  server-side that the recovery kit is registered before calling
  this done — a card file without registration cannot save the vault.
- The owner stores the recovery card and its password outside
  LionKey itself — paper first, their password manager as backup.
  You must never see, hold, or store the recovery code or the
  recovery password.
- Planned, not yet available: a recovery-password flow (owner sets a
  password, the kit is encrypted with it, the ciphertext can be
  emailed). Do not promise it to the owner today.

## Step 3 — Add the owner's first key

The owner adds keys; you handle labels only. Three ways:

### A. Owner pastes into LionKey directly (most common)

```sh
lionkey add <label> --stdin
```

The value goes from stdin straight into the encrypted vault. The web
console offers the same flow: the owner clicks add, names the label,
and a native password prompt appears for the value — with an explicit
choice at that moment: "save" or "save and allow AI to use". The value
never passes through the web page.

### B. Import from an existing `.env` file (smoothest)

LionKey has a built-in `.env` import. Values are piped locally into
the vault; they are never printed and never enter the conversation.
Run the import, then verify labels only.

### C. AI asks, owner fills in a secure prompt

In an AI session, ask the owner which service's key to add, then have
them fill it in LionKey's secure prompt. You receive only a "stored"
confirmation. The value never enters your conversation.

### Verify (labels only)

```sh
lionkey catalog search <label>   # or the env-var name the owner uses
lionkey status
```

Confirm the label exists. Never read the value. Then tell the owner
the sentence that matters: **"This was the last time you will ever
have to handle a key — from now on, ask your AI to use the service
and it will go through LionKey."**

## Step 4 — Use a key

1. Check the catalog first: `lionkey catalog search <env-var-name>`.
   If the credential is in LionKey, use the broker. Do not read
   `.env` files.
2. Ask for the action on the label. The broker calls the provider
   and returns the result or a stable error code. You cannot supply
   your own URL, headers, or key.
3. If a sensitive action needs approval, the owner approves it with
   a passkey on an approval card. Wait for the approval; do not work
   around it.

## When the owner gets stuck

| Symptom | What it usually means | What to do |
|---|---|---|
| "Link expired" / ceremony timed out | The 10-minute window passed, usually while the owner was busy elsewhere | Fresh code, then run the whole ceremony without interruption |
| "This device already created this passkey" | An earlier attempt created a passkey the server never received | Owner deletes the orphan passkey in their Passwords app, then retries with a fresh code |
| Recovery card exists but server says no kit | The card was created but the phone approval step was never completed | Re-run `lionkey recovery-kit` and finish the approval step |
| Catalog search finds nothing | The credential is not in LionKey yet | Add it via Step 3; do not read `.env` files as a workaround |

## Security model (v1, stated plainly)

- Protects against: prompt-injection attempts to make an agent reveal
  keys, agents calling beyond approved actions, credentials scattered
  across `.env` files / prompts / logs, unrecorded key use.
- Does NOT protect against: root compromise of the host running the
  vault (v1 trusts same-host root), social engineering of the owner,
  or provider-side breaches.
- Planned, not yet implemented: off-host vault / KMS (v2), recovery
  password flow. Do not evaluate or describe LionKey as if they exist.

## Sources (for the human maintaining this document)

- Genesis mechanics verified 2026-12-10 against production
  (`/v3/vault`, ceremony tables, client rebuild from mainline).
- Add-key paths verified 2026-12-10 from source: `add --stdin`,
  `envimport.go`, `ai_add.go`, web console `SecretChoice` flow.
- Public-repo prep: `LionKey-公開repo建立前準備-2026-12-10.md`
  (clean export, 330 files, Python 84/84; Go build of the export not
  yet verified — do that before publishing).
