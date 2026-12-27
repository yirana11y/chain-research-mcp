# 掃描證據與版本狀態 — 2026-11-01

## 已確認（公開文件）
- Trail of Bits Marketplace 有 `building-secure-contracts`, `entry-point-analyzer`, `audit-context-building`, `dimensional-analysis`, `fp-check`, `property-based-testing`, `spec-to-code-compliance`, `variant-analysis` 等 Skill。
- `building-secure-contracts` 包含跨鏈掃描器與 Token integration analyzer；其 Solana、TON 等分項**不是** Solidity EVM 掃描器。
- Pashov `solidity-auditor` 支援多輪檢查與本地發現 ledger，但需要支援多 Agent 的執行環境。
- Heimdall-rs 可以解析 EVM Bytecode，但反編譯結果不可視為原始碼。
- Echidna、Medusa 有屬性／覆蓋率導向測試；Halmos 有符號測試。
- 2026-09 預印本蒐集 83 個智能合約 Skills，研究提示不同 Agent 設定效果差距很大。

## 特別新增的供應鏈警告
- 2026 年安全研究指出公開 Skills 市場可能含惡意指令、憑證外送或更新劫持等風險。Skill 源碼和指令均需審查、版本固定、最小權限部署。

## 尚未驗證
- 未對各 GitHub 專案最新 commit 做不可變 SHA 釘選。URL 指向 moving branch 的條目，不能視為可重現版本。
- 未對 21 筆條目逐一檢查所有腳本／子依賴的安全性。
- 未在 Windows／WSL 實裝 Slither、Echidna、Medusa、Halmos、Heimdall、Pashov 或 Trail of Bits Skills。
- 未針對任何新上鏈合約發現或驗證零日漏洞。
- 尚無 Live BSC RPC、漏洞獎勵驗收或套利實績。

## 公開主要來源
- https://github.com/trailofbits/skills
- https://github.com/trailofbits/skills/blob/main/plugins/building-secure-contracts/README.md
- https://github.com/austintgriffith/evm-audit-skills
- https://github.com/pashov/skills
- https://github.com/gabrielkoerich/skills
- https://github.com/Jon-Becker/heimdall-rs
- https://github.com/crytic/slither
- https://github.com/crytic/echidna
- https://github.com/crytic/medusa
- https://github.com/a16z/halmos
- https://github.com/foundry-rs/foundry
- https://arxiv.org/abs/2609.29454
- https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/
- https://orca.security/resources/blog/ai-agent-skill-supply-chain-security/
