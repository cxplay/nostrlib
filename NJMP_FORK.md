# njump fork 归档说明

本仓库（`cxplay/nostrlib`）的 `njump-custom` 分支是 njump 早期使用的定制 SDK fork，现已**冻结归档**：

- njump 已将定制 SDK 直接拷入其主仓库 `third_party/nostrlib/` 作为嵌套 Go module 维护，本地/生产构建不再引用本仓库或远端 pin。
- 本仓库后续仅用于：
  1. 通过 `master` 跟踪上游 `source/master`；
  2. 保留 `njump-custom` 历史与 `archive/njump-fork-20270102` tag 作为审计参考；
  3. 如需向上游提交通用能力，可从 `source/master` 开新分支 cherry-pick 标记为 `upstreamable` 的提交。
- 请不要再向 `njump-custom` 添加新功能；定制补丁清单与同步流程以 njump 仓库的 `third_party/nostrlib/CUSTOMIZATIONS.md` 和 `doc/relay-connection-management.md` 为准。
- 上游基线：`8f05cbe`（`khatru: context handling for listener fix.`）。
