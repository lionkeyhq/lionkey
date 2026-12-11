# lionkey-agent

`lionkey-agent` 讓主機在雲端暫時連不到時，仍能使用最後一次成功取得的加密金鑰。內容交給 systemd credential store 保存；agent 不會把明文寫到磁碟，也不會把門卡放在命令列或環境變數裡。

## 安裝

把 `lionkey_agent.py` 放到主機上的固定路徑，例如 `/usr/local/lib/lionkey-agent/lionkey_agent.py`。把 `agent.example.json` 複製成 `/etc/lionkey/agent.json`，修改非機密設定，檔案權限設為 root 0644。`credstore_dir` 和 `state_dir` 會由 agent 設成 root 0700。

systemd service 使用 `LoadCredentialEncrypted=` 提供門卡。門卡實際只會出現在 `$CREDENTIALS_DIRECTORY`，不應把門卡值放入設定檔、命令列或一般環境變數。

安裝 `systemd/lionkey-agent.service` 與 `systemd/lionkey-agent.timer` 後啟用 timer。timer 開機約一分鐘執行，之後每十五分鐘執行一次，並加上最多 60 秒的隨機延遲。

## 使用

同步工作：

```sh
python3 /usr/local/lib/lionkey-agent/lionkey_agent.py sync
```

查詢目前由 agent 管理的標籤、指紋與使用它的 unit：

```sh
python3 /usr/local/lib/lionkey-agent/lionkey_agent.py which
python3 /usr/local/lib/lionkey-agent/lionkey_agent.py which password
```

查看最近成功時間、離線時間與數量：

```sh
python3 /usr/local/lib/lionkey-agent/lionkey_agent.py status
```

給不是 systemd unit 的腳本使用 credential：

```sh
python3 /usr/local/lib/lionkey-agent/lionkey_agent.py run \
  --cred lk.secret.opencode-web-server-password=OPENCODE_PASSWORD -- \
  /usr/local/bin/my-script
```

`run` 只把解密後的內容放進子程序環境。agent 本身不印出內容；命令列只會有 credential 名稱與環境變數名稱。

## 失敗處理

雲端回應錯誤、連線失敗、401、403 或 5xx 時，保留現有檔案並發送一次提醒；401/403 也可能只是主機 IP 改變，不一定是門卡作廢。雲端回應 410 時，agent 只刪除自己建立並記錄在 state 的檔案。長時間離線超過設定的上限，也只刪除這些 agent-owned 檔案。

值變更後，agent 只重啟目前 active 且明確使用該 credential 的 unit。若新值讓 unit 無法恢復 active，會用 `prev/` 的上一份加密檔案回復，再重啟一次並提醒。

所有同步會鎖住 `state_dir/lock`，避免兩個同步工作同時改檔案。`state.json` 只保存標籤、指紋、時間與檔案 ownership，不保存明文值或門卡。
