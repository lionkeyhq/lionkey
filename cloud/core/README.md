# lionkey core

This Go module holds the offline crypto library (package `core`), the HTTP client and local stores
(`client/`) and the `lionkey` program (`cmd/lionkey/`). The current protocol is lk3 (E2E-7):
`../E2E-7-SPEC.md`; design and owner rules: `../E2E-DESIGN.md`.

## The lionkey program (lk3)

| Command | What it does |
|---|---|
| `lionkey setup [--name N] [--api URL] [--no-service] [--no-browser]` | First computer: create the vault with one Face ID (synced passkey) and offer the recovery kit. Other computers: join through the 4-word ceremony. Installs the background agent and registers the MCP server with AI tools (asks first unless `--yes`). |
| `lionkey status` | This computer, log head (`seq N · hash16`), all computers with words and state, a pending recovery, the recovery-kit reminder, usable keys and keys that need approval. |
| `lionkey whoami` | Name, id, fingerprint, 4 words, vault id and log head (local only). |
| `lionkey add LABEL [--title T] [--allow-ai true\|false]` | Store a key; the value is typed into a native hidden dialog (`--stdin` reads a pipe). |
| `lionkey allow LABEL` | Ask for one Face ID so this computer's AI may use a key. |
| `lionkey run -- CMD` / `lionkey mcp` | Run a command with keys in its environment (masked output) / serve the AI tools. |
| `lionkey get --reveal LABEL` | Print a value, only to a real terminal (weak: a pty can fake one). |
| `lionkey add-computer` | Arm this computer to accept a new one (no arguments; words only through its dialog). |
| `lionkey remove-computer NAME\|ID\|FINGERPRINT\|WORDS` | Ask for one Face ID to remove another computer. |
| `lionkey recovery-kit` | Create the paper recovery code (shown only in a dialog). |
| `lionkey recover` / `lionkey recover --finish` | Lost every computer: start (72 h wait), then finish on this computer. |
| `lionkey recovery cancel` | Cancel a recovery you did not start: dialog here and Face ID on the phone. |
| `lionkey policy LABEL --allow "CMD ARGS" \| --clear` | Limit which commands a key may run with. |
| `lionkey agent [--once]` | Background agent (installed by setup): executes approved grants/removals, confirmed cancels, recovery wraps, and ceremonies left by an exited `add-computer`. |
| `lionkey reset` | Delete this computer's lionkey identity and log after a "yes" in a dialog or terminal. |

Threat model kept (plan v2 §1): words typed into the old computer's native dialog stop a replaced
Worker or page from enrolling its own machine; words never come from argv; passkey approvals give
consent and transferable evidence; holders wrap only to pinned keys; the hash-chained log on every
computer detects forks; the recovery code never touches stdout, a page or an AI chat, and a recovery
waits 72 h; values go in only through native dialogs and never to stdout. Out of scope: a program
running as the same user can read that computer's device key and can fake a TTY.

## The crypto library

This offline Go library started as E2E-1 of `../E2E-DESIGN.md`. It has no network or disk operations. Use Go 1.26 and the checked-in vendor tree.

`GenerateDeviceKeys` creates X25519 encryption and Ed25519 signing pairs from an `io.Reader`; use `crypto/rand.Reader` in production. `NewOVK` and `NewDEK` use `crypto/rand.Reader`. Encode binary keys and signatures with `EncodeBase64` / `DecodeBase64` (strict unpadded base64url).

`SealItem` / `OpenItem` encrypt an item with its DEK. `WrapDEKWithOVK` / `UnwrapDEKWithOVK` wrap a DEK for owners. `WrapOVKWithRecovery` / `UnwrapOVKWithRecovery` wrap an OVK with a recovery key. All use AES-256-GCM with random 12-byte nonce and encode `lk2.<base64url nonce>.<base64url ciphertext-and-tag>`. The item and DEK AAD are respectively `lk2/item|item_id|version` and `lk2/dek|item_id|version`; recovery AAD is `lk2/recovery`.

`WrapToDevice` / `UnwrapForDevice` use RFC 9180 HPKE base mode (X25519/HKDF-SHA256, HKDF-SHA256, AES-256-GCM). Their format is `lk2.<base64url encapsulated-key>.<base64url ciphertext-and-tag>`. Purpose is `ovk` or `dek`; OVK requires empty item ID and version. Device ID, purpose, and item context are bound as specified in the design. IDs and versions are nonempty strings without `|` for unambiguous contexts.

`SignItem` / `VerifyItem` and `SignGrant` / `VerifyGrant` sign the exact UTF-8 wire strings in the design, with lowercase SHA-256 hex of the complete encoded blob. Labels must be nonempty and cannot contain `|`. `VerifyItemWithRoster` and `VerifyGrantWithRoster` additionally require the signer to be a roster member. Callers must first authenticate the roster using `VerifyRosterChain` against their securely pinned roster, and must retain the latest accepted roster to prevent rollback; the helpers assume their roster is trusted.

`NewGenesisRoster` takes an Ed25519 private key; `NextRoster` accepts a previous roster, a slice of Ed25519 public keys and a previous member's private key. Members are unpadded base64url strings in lexicographic order without duplicates. Canonical roster JSON is UTF-8, no whitespace, with object keys sorted lexicographically (`members`, `prev_hash`, `sig`, `signer`, `version`), Go JSON string escaping, and version as an unsigned decimal integer. Signatures cover the same canonical object without `sig`. `prev_hash` is lowercase hex SHA-256 of the complete canonical previous roster including `sig`. Genesis has version 1 and empty previous hash. The pinned roster is the trust anchor; the chain argument contains subsequent rosters only.

`NewRecoveryCode` produces 128 random bits in unpadded RFC 4648 base32, grouped in fours (the final group has two characters). `ParseRecoveryCode` ignores ASCII spaces and dashes and accepts either case; `DeriveRecoveryKey` applies Argon2id (3 passes, 65536 KiB, 4 threads, 32 bytes) to the decoded 16 bytes, requiring a salt of at least 16 bytes. Store a unique random salt alongside the recovery blob.

Run tests offline at low priority:

```sh
nice -n 19 ionice -c3 go test -mod=vendor ./...
```

The checked-in vectors are regenerated from fixed test-only inputs and compared during `TestWriteVectors`. To intentionally rewrite them after reviewing a format change:

```sh
nice -n 19 ionice -c3 go test -mod=vendor -run TestWriteVectors -update
```

The vectors contain public test secrets only; never use them for real vaults.

### lionkey run 與 AI 工具：保護範圍

**保護什麼。** lionkey run 在程式啟動時把金鑰交給它。金鑰不寫入檔案，不出現在指令列，也不進 AI 助理的對話和紀錄。就算金鑰以 base64、hex 或網址編碼的形式出現在輸出裡，也會遮蔽。每次使用都會留下紀錄，事後查得到。

**不保護什麼。** 如果 AI 助理被欺騙，例如網頁裡藏了指示，它可能刻意把金鑰送到別的地方，lionkey 擋不住這種情況。另外，如果 AI 工具和 lionkey 裝在同一台電腦，能自己開終端機的 AI 可以呼叫 lionkey run，也可能讀到裝置金鑰。遮蔽功能也有極限：把金鑰切開、壓縮或加密後，就認不出來了。

**指令限制。** 可以限制一把金鑰只能跑特定指令，例如 `lionkey policy LABEL --allow "git push"`。比對方式是指令開頭要完全符合。這能減少被誤導的 AI 可做的事，但不是沙箱。政策檔沒有簽章，伺服器端只能移除或新增限制，無法憑空發放金鑰。

**一條鐵則。** 把恢復碼抄在紙上收好，不要拍照，也不要貼給任何人或任何 AI。

### lionkey run and AI tools: what it covers

**What it protects.** lionkey run hands the key to your program at start. The value is never written to a file, shown on the command line, or placed into the AI assistant's conversation or logs. If it shows up encoded (base64, hex, URL encoding), output is masked. Every use is recorded for later review.

**What it does not protect.** An AI that has been tricked (for example, by instructions hidden in a web page) and deliberately sends the key somewhere is outside this scope. If an AI tool with shell access runs on the same computer, it can call lionkey run itself and may read the device key. Masking also cannot recognise transformations such as splitting, compressing, or encrypting the value.

**Command restrictions.** You can limit a key to specific commands, e.g. `lionkey policy LABEL --allow "git push"`. Matching is an exact argument-prefix match. This reduces what a confused AI can do, but it is not a sandbox. Policies are not signed: the server can only remove or add restrictions, never grant a key.

**One rule.** Keep the recovery code on paper. Never photograph it or paste it to anyone or any AI.
