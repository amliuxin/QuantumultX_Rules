# QuantumultX_Rules

自动化构建与自托管的 **Quantumult X** 分流规则与基础配置模板。

## 项目结构

- `QuantumultX_Base.conf`：开箱即用的 Quantumult X 基础配置模板（填入订阅与个人 MitM 证书即可使用）。
- `remote/filter_remote/`：自动聚合、清洗、后缀树压缩及跨分类去重后的 Quantumult X 分流规则集（`.list`）。
- `rules_config/`：
  - `sources.json`：声明式上游规则源、排除域名与跨文件去重优先级定义。
  - `patches/*.list`：本地自定义补充/修正规则（不会被自动同步覆盖）。
- `scripts/sync_rules.py`：零第三方依赖的 Python 规则同步与编译脚本。
- `.github/workflows/sync-rules.yaml`：GitHub Actions 每周定时拉取上游并自动提交变更。

## 活跃上游规则源

- [`Repcz/Tool`](https://github.com/Repcz/Tool)：多平台自动化分类分流规则
- [`MetaCubeX/meta-rules-dat`](https://github.com/MetaCubeX/meta-rules-dat)（`v2fly/domain-list-community`）：AI（`category-ai-!cn`）、流媒体、游戏及各平台精细域名库
- [`Loyalsoldier/surge-rules`](https://github.com/Loyalsoldier/surge-rules)：Apple / iCloud、Telegram CIDR 及中国大陆 IP 段（`cncidr`）
- [`TG-Twilight/AWAvenue-Ads-Rule`](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)：秋风移动端低误杀广告 SDK 拦截规则
- [`ACL4SSR/ACL4SSR`](https://github.com/ACL4SSR/ACL4SSR)：GFWList、SteamCN、国内主流域名补充
- [`fmz200/wool_scripts`](https://github.com/fmz200/wool_scripts)：Quantumult X 去广告与应用净化重写规则

## 本地手动更新

```bash
# 拉取最新上游并更新 remote/filter_remote/*.list
python scripts/sync_rules.py

# 仅测试拉取与编译校验（不写入文件）
python scripts/sync_rules.py --dry-run
```
