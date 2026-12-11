# 實作備註

## 已完成

- 建立 `lionkey_agent.py`：root-only CLI、HTTPS pull、禁止 redirect、20 秒 timeout、只對 network/5xx retry、卡片只從 `$CREDENTIALS_DIRECTORY` 讀取。
- 實作 label 到 systemd credential name 的純函式映射、碰撞處理、伺服器資料驗證、500 筆上限與 32 KiB 值上限。
- 實作 0700 目錄、0600 檔案、加密值 stdin、fsync、atomic rename、`state.json` ownership、`prev/` rollback 與 `fcntl.flock`。
- 實作 200、410、401/403、429、5xx、network failure、警告門檻與離線過期清除流程。
- 實作依 unit file/drop-in 的 `LoadCredentialEncrypted=` exact token 與 `ImportCredential=` glob 掃描，以及 active unit 的 try-restart/rollback。
- 實作 `which`、`status`、`run --cred NAME=VAR -- CMD`，並避免值與門卡出現在輸出、alert 或子程序 argv。
- 建立 systemd service/timer、範例設定、繁體中文 README 與 fake-based pytest。

## 偏差與原因

- `state.json` 另加了 `previous` 與 `alert_times` 欄位。這是實作 6 小時 alert 去重，以及在 unit restart 失敗時知道 `prev/` 對應 metadata 所需；不會保存明文值或門卡。
- alert command 缺少或失敗時使用 stderr 的 priority-err 形式；沒有直接呼叫 journald API，因為 agent 必須只依賴 Python 標準函式庫。這符合規格允許的 stderr fallback。
- service 的 `ExecStart` 假設檔案安裝到 `/usr/local/lib/lionkey-agent/lionkey_agent.py`。規格沒有指定安裝路徑；若部署到其他路徑，需同步修改 unit。

沒有其他刻意的功能偏差。

## 測試

命令：

```sh
nice -n 19 ionice -c3 python3 -m pytest -q -p no:cacheprovider cloud/agent/tests/test_agent.py
```

結果：`16 passed in 2.68s`

## 已知限制

- 依本次任務的安全限制，沒有執行真實 `systemd-creds`、`systemctl`、網路服務或正式環境同步；所有測試都用注入的 fake。
- 因此尚未做實機 systemd credential store、unit restart 及雲端 API 的整合 smoke test；部署前應在隔離主機以測試門卡驗證。
