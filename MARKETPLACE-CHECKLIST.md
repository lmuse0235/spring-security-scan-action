# Marketplace / promo checklist（草稿，未 publish）

## 發布前必備
- [ ] 建公開 repo（建議名 `spring-security-scan-action`，與 README 的 `uses:` 一致；改名要同步改 README + examples/workflows）
- [ ] `action.yml` 在 repo 根目錄（已備）；name/description/branding 已填（shield/green）
- [ ] README 一頁版已備（安裝、9 項檢查、範例輸出、限制聲明）
- [ ] LICENSE（MIT，已備）
- [ ] 打 tag `v1.0.0` 並建 moving tag `v1`；GitHub Release 勾選 "Publish this Action to the GitHub Marketplace"
- [ ] Marketplace 分類：Code quality / Security；勾選接受 Marketplace 條款（需帳號完成 2FA）
- [ ] 發布前在本 repo 自跑一次 workflow（dogfood）：對 examples/vulnerable 應紅、examples/fixed 應綠
- [ ] 確認 scanner 與已發布的 lmuse0235/spring-security-scan 同步：本版 SEC001 已修
      （`/actuator/health` 精確路徑不再誤判 High、`anyRequest().permitAll()` 明確 High），
      建議回同步到原 repo 或在 README 註明差異

## Promo（發布後，依序、不要一次全發）
- [ ] 原 repo spring-security-scan README 加 Action 連結（互相導流）
- [ ] 一篇短文（DEV.to / Medium / 部落格）：「AI agent 為了讓測試變綠，把 API 打開了」
      附 vulnerable→fixed 對照與 workflow 片段，結尾放 Action 連結
- [ ] Hacker News Show HN / r/java / r/springboot：標題講問題不講產品，附範例輸出
- [ ] X / Threads 一則：9 項檢查清單圖 + 連結
- [ ] Checkmate 投稿 demo 中提及：同一引擎的 Chainguard Check 版（Spring Guard）+ Action 版
- [ ] 回覆 issue 節奏：假陽性回報優先修（信任來源），每修一條加 regression test

## 成功指標（對齊 14 天 stop-loss）
- Marketplace 上架後 14 天：安裝數 / stars / 外部 issue 任一 > 0 才繼續投入 promo；
  全 0 則停在「已上架」狀態，不再花時間推廣。
