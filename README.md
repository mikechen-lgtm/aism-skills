# AISM Skills

讓 AI 助理（Claude Code、Claude 或其他會讀 Skill 的代理）操作 **AISM 安全檢查平台**：

| Skill | 用途 |
|---|---|
| `aism-setup` | 把管理金鑰（或執行期金鑰）安全存到本機私有設定，並確認連得上 |
| `aism-platform` | 一句話完成平台操作：建專案、元件與工具、自訂敏感規則與試算、上傳測試資料集、批次評估與複測比較；受保護的變更只會提出，須由客戶在 AISM 入口輸入密碼核准 |
| `aism-guard` | 把 AISM 檢查接進 AI 應用（聊天機器人、代理、RAG、上傳流程），並在不能繼續時確實停下 |

每個 Skill 的 `scripts/aism_client.py` 是同一份用戶端（只用 Python 標準函式庫）。本倉庫不含任何金鑰。

## 安裝

對 AI 助理說：「幫我安裝 AISM Skills：<本倉庫網址>」。它會：

1. 取得本倉庫，把 `aism-setup/`、`aism-platform/`、`aism-guard/` 複製到 `~/.claude/skills/`（個人）或專案的
   `.claude/skills/`（隨專案提交，但不要提交金鑰）。Claude 應用程式則將各資料夾壓成 zip 在設定的 Skills 上傳。
2. 請您在 AISM 入口建立**管理金鑰**（擁有者在「金鑰」頁提出並核准；金鑰只顯示一次），然後把金鑰交給它，
   或在終端機自行輸入。`aism-setup` 會存到 `~/.config/aism/aism.env`（權限 600）並執行 `doctor` 確認。

之後即可直接說需求，例如「幫 support-bot 加一條規則，提到 Project Falcon 就擋」、「用這份測試資料跑一次評估」、
「把 AISM 檢查接進我的聊天機器人」。

## 安全設計

- 管理金鑰不能執行檢查，執行期金鑰不能做管理操作。
- 切換阻擋／觀察、建立／輪替／停用金鑰、登記或授權工具、放寬元件權限或外傳目的地、設定探測網址、移除或放寬
  敏感規則、刪除資料與報告，都只能「提出」，由客戶在入口確認；Skill 會回傳確認連結。新金鑰只交給核准的人。
- 管理金鑰可以隨時停用自己（`aism_client.py disable-self`）。
- 只有 `may_continue` 為 true 才可繼續；錯誤、逾時、連不上一律停下。

## 授權

MIT，見 `LICENSE`。
