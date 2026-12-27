# Chain Research MCP v0.1 — Windows 本機工具

**用途**：讓 Codex／DSH／支援 stdio MCP 的 Agent 使用同一套唯讀 EVM 研究工具，並沿用 Contract Audit Lab 的本地 Solidity 初篩能力及審計 Skills 索引。

這是可以直接執行的 **MCP stdio Server**，不是只提供設計圖。使用 Python **3.11+**，沒有額外 PyPI 依賴，不會要求私鑰、不會簽名或發送交易。最初版本沒有持續背景掃描，也不能宣稱找到可獲利的漏洞。

## 第一件事：在 Windows 驗證工具確實可以跑

1. 解壓縮這個資料夾到 `C:\chain-research`（也可放其他位置）。
2. 在 PowerShell 執行：

```powershell
cd C:\chain-research
py -3 --version
py -3 smoke_test.py
py -3 -m unittest discover -s tests -v
```

`smoke_test.py` 不需要外網。應輸出 `MCP handshake: PASS`、`Tool discovery: PASS`、`Health: PASS`、`Local Solidity audit: PASS`。

> 若你的 `py -3` 指向低於 3.11 的 Python，請安裝 Python 3.11+，或改用合適版本的 Python 執行檔。

## 第二件事：設定 RPC（只需讀取權限）

**推薦**：在 Codex 的 `config.toml` 中設定 MCP 伺服器的專屬環境變數。範例見 [config_examples/codex_config.toml.example](config_examples/codex_config.toml.example)。

最少只要一條鏈：

```powershell
$env:CHAIN_RPC_BSC="https://bsc-dataseed.bnbchain.org"
$env:CHAIN_RESEARCH_ROOT="C:\chain-research\examples"
```

以上環境變數僅對**目前 PowerShell 程序與其子程序**有效，無法自動注入從其他程序啟動的 Codex。對 Codex 請使用 TOML 的 `[mcp_servers.chain_research.env]`。

- 支援 EVM 鏈名：`bsc`、`base`、`ethereum`、`arbitrum`、`optimism`、`polygon`。
- 每條鏈需要設定 `CHAIN_RPC_BSC`、`CHAIN_RPC_BASE`、`CHAIN_RPC_ETHEREUM` 等環境變數。
- BSC 公開 RPC 來自 BNB Chain 官方文件，但公開 RPC 可能限流、無歷史資料或不穩定。Base 範例也可能限流。
- 本專案不會自行提供 API Key，也沒有預設私鑰。

## 第三件事：接 Codex（不覆蓋既有設定）

打開 `%USERPROFILE%\.codex\config.toml`，**把以下區塊附加到原有設定最後**，不要刪除既有 MCP Servers：

```toml
[mcp_servers.chain_research]
command = "py"
args = ["-3", "C:\\chain-research\\mcp_server.py"]
startup_timeout_sec = 20
tool_timeout_sec = 30

[mcp_servers.chain_research.env]
CHAIN_RESEARCH_ROOT = "C:\\chain-research\\examples"
CHAIN_RPC_BSC = "https://bsc-dataseed.bnbchain.org"
CHAIN_RPC_BASE = "https://mainnet.base.org"
```

重啟 Codex，使用 `codex mcp list`（或 Codex 介面中的 MCP 清單）檢查 `chain_research`。接著問 Agent：「呼叫 `server_health`，再呼叫 `chain_head` 查 BSC 最新區塊」。

如果安裝位置不是 `C:\chain-research`，請同步改掉 `args` 和 `CHAIN_RESEARCH_ROOT` 的路徑。TOML 內的 `\\` 是正常的跳脫格式。

## DSH / 其他 Agent 整合

DSH 必須支援**啟動並維持 MCP stdio 子程序**；把啟動命令設定為 `py -3 C:\chain-research\mcp_server.py`，並提供同樣的 `CHAIN_RPC_*` 與 `CHAIN_RESEARCH_ROOT` 環境變數。

本包**沒有直接修改 DSH 的 profile／session／MCP 設定**，因為尚未驗證你安裝版本的 MCP 載入介面。不要直接假設 Codex TOML 可以複製進 DSH。

ChatGPT 網頁目前也不能直接從本對話使用你的 `localhost`；需由你的環境提供可連接的受控通道，且依帳號和產品可用性而定。此包不包含網際網路端點或隧道服務。

## MCP 工具清單

| 名稱 | 用途 | 是否需要 RPC |
|---|---|---|
| `server_health` | 查看版本、已設定的鏈、唯讀狀態 | 否 |
| `knowledge_lookup` | 檢索隨附 21 項 Skills／工具知識索引 | 否 |
| `audit_local_solidity` | 只掃描允許資料夾內的本地 Solidity | 否 |
| `chain_head` | 鏈 ID 和最新區塊 | 是 |
| `native_balance` | 公開地址的原生幣餘額 | 是 |
| `contract_overview` | 部署 Bytecode 長度、SHA-256、常見合約 Getter | 是 |
| `contract_view` | 固定白名單 Getter（ERC20、V2 Pair、ERC4626） | 是 |
| `compare_v2_pairs` | 同區塊兩個 V2 池的雙向試算 | 是 |

## 可實際測的範例

在 Codex／支援 MCP 的 Agent 中：

- 「使用 `chain_head` 查看 BSC 的最新區塊與 Chain ID」
- 「使用 `contract_overview` 讀取我指定的公開 ERC20 地址」
- 「使用 `contract_view` 查看指定 Token 的 `decimals`」
- 「使用 `knowledge_lookup` 查 Slither 的限制」
- 「用 `audit_local_solidity` 檢查 `ToyAdminToken.sol` 的危險權限訊號」
- 「對兩個已知 Uniswap V2 類型的池，使用 `compare_v2_pairs` 試算 *毛*價差；不可直接交易」

## 對原始碼與安全研究的限制

- 合約 `contract_overview` 只有 runtime-bytecode 指紋，不會自動取得區塊瀏覽器完整驗證原始碼。
- `audit_local_solidity` 沿用 v0.5 的**文字啟發式**分類，尚未整合 Slither／Echidna／Heimdall 實際執行。結果不證明有漏洞。
- `knowledge_lookup` 只查參考資料，不安裝或執行第三方 Skills。
- V2 試算沒有扣除 gas、Token 稅、MEV 或真實 router 成交約束；**不是可成交套利訊號**。
- 工具明確禁止交易簽章、廣播與任意 calldata。詳細見 [docs/SECURITY.md](docs/SECURITY.md)。

## 驗證狀態

已於產物環境以 Python 3.13 進行單元／整合測試，涵蓋 MCP stdio 請求、測試 HTTP RPC、錯誤鏈 ID、Getter ABI 解碼、V2 雙池數學、存取範圍與廣播拒絕。**未測試使用者實際 Windows、Codex 或 DSH 的連線，也沒有成功連上外部真實 RPC**。

參考規範：
- https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- https://modelcontextprotocol.io/specification/2025-11-25/server/tools
- https://learn.chatgpt.com/docs/extend/mcp
- https://docs.bnbchain.org/bnb-smart-chain/developers/json_rpc/json-rpc-endpoint/
