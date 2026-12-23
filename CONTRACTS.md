# CONTRACTS.md — 子系统不变契约

> R985 建立（借鉴 Magpie docs/subsystems「哪些行为要保持不变」机制）。
> 每条契约=拆分/重构/重写时**必须保持不变**的行为；违反=回归。来源轮次标注可溯。
> 配套：`tests/_tests_core.py` 等处的断言是契约的可执行形态；本文件是契约的**显式清单**。

## 引擎主链路（engine/pipeline）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| C1 | 完全离线：运行时零联网、零明文落盘 | 全量回归+设计约束 | 铁律 |
| C2 | 可逆假名：映射表+留痕，可还原原文 | mapping 定点 | 铁律 |
| C3 | 等长假名保版式：替换不改变文档布局 | docx/pdf 定点 | 假名池路线 |
| C4 | placeholder 策略 fail-closed：策略缺失拒绝处理而非静默跳过 | pipeline 守卫 | r9xx |

## 正则引擎（rx.py）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| R1 | 512 编译缓存：满 512 整表清除（对齐 CPython re._cache 语义） | rx 定点（热路径 556× 实测） | R983 接收 386 |
| R2 | 超时守护 fail-closed：_TimeoutPattern 包装全部入口（search/match/findall/finditer/sub） | rx 定点 | R976 |
| R3 | purge() 必须同时清 _COMPILE_CACHE 与 re.purge()——改规则不生效风险的解法 | rx 定点 | R983 |
| R4 | regex 引擎失败降级标准 re（语法差异保功能） | rx 定点 | R9xx |

## 规则族（rules*.py）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| L1 | rules_base 零依赖基座：不 import 其他 rules_* 模块（拆分后分层） | 静态检查（J-0321 代码图谱待落地后自动化） | R983 接收 386/387 |
| L2 | 三批拆分后 digest 逐位不变（match_rules 全量输出） | digest 门禁（5801 段 d33a95b60b0f2acb） | R983 |
| L3 | OFFICER_NAME/JUDICIAL 对 rules_role 延迟导入（避免循环依赖） | rules_person_scan 导入结构 | R983 接收 387 |

## OFD 格式（ofd_handler.py）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| O1 | 混合页覆盖率阈值 0.5（对齐 PDF J-0368 口径）：整页扫描图+文字层按扫描页处理 | test_ofd_hybrid_page_coverage | R982 |
| O2 | 内嵌图片 OCR 涂黑（r175）：_is_ofd_image 全类型覆盖 | test_ofd_image | r175 |
| O3 | J-0008 电子签章：改写使验签失效须显式告知（只读探测） | ofd 定点 | J-0008 |
| O4 | 无文本层+OCR 关闭：原样保留+显式告警（不涂黑） | fail_closed_on_no_ocr 语义 | r175 |

## 图片与印章

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| S1 | 印章检测**只提示不涂黑**（自动遮挡公章破坏案卷可用性） | _tests_hardening + _tests_review_gui | r92/r337 |
| S2 | seal_detect 默认关闭（detect_seals=False），用户按需开启 | config 默认值 | r92 |

## 测试基建（tests/）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| T1 | GUI 源码扫描断言一律用 _harness.gui_sources() 拼接（gui.py+8 Mixin），禁单文件读取 | 20 处调用点 | R983 |
| T2 | QApplication 实例化测试单测单进程（_GUI_ISOLATED 13 项）——Qt 全局态累积污染 | run_tiered 调度 | R983 接收 385 |
| T3 | 快层不含重型（成本表 _cost_local.json 本机私有） | run_tiered | r450 |
| T4 | 回退检查：P0/P1 修复撤掉修复测试必须真实 FAIL（编译错误/skip 不算） | SOP 第八章 | R985 |

## 协作（工具链）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| P1 | 补丁夹=产品版本序权威；bundle=低频兜底/审计（不阻塞每轮清零） | _sync_check | R983 决策 |
| P2 | 改过未发放必随包；pack 后必跑 --baseline 重设基线 | packer | 事故④/③ |
| P3 | 只走 PATCH_LEDGER 账本（撞号/分叉可审计） | patch_ledger | 事故⑧ |

## CLI 退出码（cli.py/exitcodes.py）

| # | 契约 | 断言位置 | 来源 |
|---|---|---|---|
| E1 | 退出码语义固定：0=SUCCESS/1=RUNTIME_FAILURE/2=USAGE_ERROR/3=FAIL_CLOSED（预留），数值永不复用改义 | redact/exitcodes.py 对照表 | J1136 J-0397① |
| E2 | 禁猜 stderr：调用方只以退出码判定成败，stderr 文本不构成契约 | exitcodes.py 契约条款 | J1136 J-0397① |

## 维护规则

- 新契约：随轮次追加（契约+断言位置+来源轮次）
- 契约变更：必须在迭代日志记档理由+更新断言（断言与契约同步改）
- 拆分/重写轮：开工前读本文件，完工后逐条核对
