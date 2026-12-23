"""检测置信标定与灰区分诊（Z-0232 落地，2026-12-23）。

基石（jishi）借鉴项：把检测命中按校准置信度分三区——
  * conf >= pending_high（默认 0.75）：自动生效（照常替换）；
  * pending_low <= conf < pending_high（灰区 [0.60, 0.75)）：待确认流——
    按配置 hold（不替换，进复核页待确认组人工兜底）或 flag（照常替换
    但登记待复核）；
  * conf < pending_low（默认 0.60）：直接丢弃（噪声不值得人工核对）。

为什么需要「标定」层：本库 Candidate.score 是规则族内部优先级
（1.00 校验位 / 0.95 上下文强命中 / 0.80 结构化弱校验 / 0.60 词典形态），
不是跨类型可比的概率置信度——blind3 实测规则路 PERSON 主检测路大量落在
0.46~0.62（英文名 0.5 段亦为真阳性），照搬基石的绝对阈值会把主检测路
整体打进灰区（blind3 候选 28% 不替换，泄漏率回退）。标定层把
(source, type, score) 映射到本库实证精度口径：
  * 校验位/强结构族（身份证/USCC/银行卡/车牌/护照/执法证号/邮箱/URL/
    IP/证照编号）→ 0.99：格式即证据，误伤极低；
  * 结构化族（案号/文号/社交通信/密钥/账号/日期/金额）→ 0.95；
  * 执法/司法人名（上下文强命中）→ 0.95；
  * PERSON 规则路 → 0.85：词典+形态主检测路，经 r955/r970/R977 等守卫
    后精度高，且 PERSON 是泄漏第一大类（hold 代价最大），必须自动生效；
  * ORG 规则路分段：score >= 0.70（完整后缀形态）→ 0.78 自动；
    score < 0.70（lazy 滑行碎片段，r966/r973/r954 反复对抗的误伤源）
    → 0.62 灰区——灰区主体即此段（blind3 实测 57 候选，其中英文城市名
    误报与真机构简称并存，语义歧义正是灰区定义）；
  * ADDRESS → 0.76 / HOST → 0.78 / ID_NO → 0.75：均为 blind3 GT 类型
    （30/55/68 值），hold 泄漏代价大于误伤收益，自动生效；
  * ID_CARD_SUSPECT → 0.45：已有疑似流（不替换只记清单），不入灰区；
  * ner 路：PERSON 族 0.85 / DATE、AMOUNT 0.95；ORG/ADDRESS 用 raw
    score（tagger 0.6~0.9 本身近置信度语义，低分自然落灰区）。

默认 pending_triage="off"：全链路零行为变化（digest/blind3 逐位不变）；
GUI 高级选项可切 flag / hold。
"""
from __future__ import annotations

# ---- 校准置信度常量（本库实证精度口径，详见模块 docstring） ----
CONF_CHECKSUM = 0.99     # 校验位/强格式族
CONF_STRUCT = 0.95       # 结构化弱校验族 + 日期/金额
CONF_NAME_CTX = 0.95     # 执法/司法人名（上下文强命中）
CONF_PERSON_RULE = 0.85  # PERSON 规则路主检测路
CONF_ORG_FULL = 0.78     # ORG 完整后缀形态（score >= 0.70）
CONF_ORG_FRAG = 0.62     # ORG lazy 滑行碎片段（score < 0.70）——灰区主体
CONF_ADDRESS = 0.76      # blind3 GT 类型，hold 泄漏代价大
CONF_HOST = 0.78         # blind3 GT 类型（55 值）
CONF_ID_NO = 0.75        # 边界自动（>= pending_high）
CONF_SUSPECT = 0.45      # 疑似身份证（已有疑似流）
CONF_NER_DEFAULT = 0.80  # ner 路未登记类型

# 分数阈值：规则路 ORG 完整形态/碎片段分界（rules.py match_org 的
# lazy 滑行产物集中在 <0.70 段）
_ORG_FULL_SCORE = 0.70

_CALIB_CHECKSUM = frozenset({
    "ID_CARD", "USCC", "BANK_CARD", "PLATE", "PASSPORT",
    "OFFICER_ID", "EMAIL", "URL", "IP_ADDR", "LICENSE_NO",
})
_CALIB_STRUCT = frozenset({
    "CASE_NO", "DOC_NO", "SOCIAL", "SECRET", "ACCOUNT",
    "DATE", "AMOUNT",
})
_NAME_TYPES = frozenset({"PERSON", "OFFICER_NAME", "JUDICIAL_NAME"})


def calibrated_conf(cand) -> float:
    """Candidate -> 校准置信度 [0,1]（口径见模块 docstring）。

    只读 source/type/score 三个字段，不碰原文；对缺字段候选安全
    （getattr 兜底）。
    """
    src = getattr(cand, "source", "rule") or "rule"
    typ = getattr(cand, "type", "") or ""
    try:
        score = float(getattr(cand, "score", 1.0) or 1.0)
    except (TypeError, ValueError):
        score = 1.0
    if typ == "ID_CARD_SUSPECT":
        return CONF_SUSPECT
    if src == "ner":
        if typ in _NAME_TYPES:
            return CONF_PERSON_RULE
        if typ in ("DATE", "AMOUNT"):
            return CONF_STRUCT
        if typ in ("ORG", "ADDRESS"):
            # tagger 分数本身近置信度语义；夹到 [0.5, 0.9] 防极端值
            return min(max(score, 0.5), 0.9)
        return CONF_NER_DEFAULT
    if typ in _CALIB_CHECKSUM:
        return CONF_CHECKSUM
    if typ in _CALIB_STRUCT:
        return CONF_STRUCT
    if typ in ("OFFICER_NAME", "JUDICIAL_NAME"):
        return CONF_NAME_CTX
    if typ == "PERSON":
        return CONF_PERSON_RULE
    if typ == "ORG":
        return CONF_ORG_FULL if score >= _ORG_FULL_SCORE else CONF_ORG_FRAG
    if typ == "ADDRESS":
        return CONF_ADDRESS
    if typ == "HOST":
        return CONF_HOST
    if typ == "ID_NO":
        return CONF_ID_NO
    return CONF_NER_DEFAULT


def triage_class(conf: float, low: float, high: float) -> str:
    """三区分诊：返回 "drop" / "pending" / "auto"。

    low < high 必须成立（config 校验保证）；conf 恰等于 high 时自动。
    """
    if conf < low:
        return "drop"
    if conf < high:
        return "pending"
    return "auto"
