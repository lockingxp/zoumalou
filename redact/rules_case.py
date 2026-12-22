# -*- coding: utf-8 -*-
"""车牌/案号/文书号识别族（J-0334 第二批，自 rules.py::match_rules 拆出）。

PLATE / CASE_NO / DOC_NO 三族。拆分依据与等价性口径同 rules_ids。
"""
from __future__ import annotations

from typing import Callable, List

from .rules_base import RuleHit
from .rules_patterns import (
    RE_CASE_NO,
    RE_DOC_NO,
    RE_DOC_NO_BARE,
    RE_PLATE,
    RE_PLATE_INTL,
    _case_trim_head_bracket,
    _extend_case_prefix,
    _trim_case_person_prefix,
)


def match_case(folded: str, enabled, has_digit, has_alnum, add: Callable, hits: List[RuleHit]) -> None:
    """车牌/案号/文书编号（原 match_rules 车牌~文书编号段）。"""
    # --- 车牌（第二字必字母，has_alnum 门控）
    if has_alnum and "PLATE" in enabled:
        for m in RE_PLATE.finditer(folded):
            add("PLATE", m, 0.80)
        # r150：国际车牌格式——英式 AB12 CDE / 美式 ABC-1234 / 欧盟 AB 1234 CD
        # 需上下文词守卫（车牌/Plate/号牌），防裸字母数字串误报
        _PLATE_CTX = ("车牌", "車牌", "plate", "Plate", "号牌", "車牌號", "license plate")
        for m in RE_PLATE_INTL.finditer(folded):
            ctx = folded[max(0, m.start() - 20): m.end() + 20]
            if any(k in ctx for k in _PLATE_CTX):
                add("PLATE", m, 0.60)

    # --- 案号（年份锚定，必含数字）
    if has_digit and "CASE_NO" in enabled:
        for m in RE_CASE_NO.finditer(folded):
            # group 1 = 去掉「案号：」标签后的案号本体（标签保留可读性）
            if not (m.group(1) and m.group(1).strip()):
                continue
            s, e = m.span(1)
            # J965（J-0348）+ 对方 r962 审计 P0（J1004 合并双保留）：
            # 头部人名括注先剥出脱敏区（J-0348），再裁到年份起点让人名
            # 由 PERSON 路收治（对方 r962，跨行路径已同口径双应用）。
            s = _case_trim_head_bracket(folded, s)
            _s2 = _trim_case_person_prefix(m)
            if _s2 is not None:
                s = _s2
            # 向左延展机构简称前缀（烟农肥料交 / 烟蓬农（肥料）罚告）：
            # 逐字守卫挡掉句首动词（避免「当事人收到…」整段吞入），
            # 且能成对跨过括号，使「（肥料）」这类夹在类型里的括号留在脱敏区内。
            ls = _extend_case_prefix(folded, s)
            hits.append(RuleHit("CASE_NO", ls, e, folded[ls:e], 0.80))
        # r623（网络语料换行案号补召）：FoldedText 把换行当硬边界（防跨行
        # 人名误连，r016 决策），但 md 文书里「〔\n2013\n〕\n16\n号」
        # 这类排版换行案号因此漏识别，审计按 normalize_for_key 去空白后
        # 又拼回成键报真残留。这里仅在 folded 含换行时构造去换行视图，
        # 用同一 RE_CASE_NO 补召，只登记「原文区间含换行」的新候选；
        # 无换行文本零行为变化、零性能开销。
        if "\n" in folded:
            _case_chars, _case_pos = [], []
            for _i, _ch in enumerate(folded):
                if _ch in "\r\n":
                    continue
                _case_chars.append(_ch)
                _case_pos.append(_i)
            _case_norm = "".join(_case_chars)
            for _m in RE_CASE_NO.finditer(_case_norm):
                if not (_m.group(1) and _m.group(1).strip()):
                    continue
                _s0, _e0 = _m.span(1)
                _s, _e = _case_pos[_s0], _case_pos[_e0 - 1] + 1
                # J965（J-0348）：与主路径同口径——头部人名括注剥出脱敏区
                _s = _case_trim_head_bracket(folded, _s)
                _raw = folded[_s:_e]
                if "\n" not in _raw:
                    continue  # 普通形态已由上面的主路径覆盖
                if any(h.start < _e and h.end > _s for h in hits):
                    continue  # 与既有候选重叠，不重复登记
                # r626：与主路径同口径收纳机关名前缀（跨行形态也一样）
                # r962 审计 P0：跨行形态同口径裁人名前缀
                _s2 = _trim_case_person_prefix(_m)
                if _s2 is not None:
                    _s = _s2
                _ls = _extend_case_prefix(folded, _s)
                hits.append(RuleHit("CASE_NO", _ls, _e, folded[_ls:_e], 0.80))

    # --- 文书/证据编号（抽样单、检验报告等附随文书流水号，须带 编号/No. 引导词）
    if has_digit and "DOC_NO" in enabled:
        for m in RE_DOC_NO.finditer(folded):
            if m.group(1) and m.group(1).strip():
                add("DOC_NO", m, 0.85, group=1)
        # 无引导词但紧跟文书标题的编号（YT2025076的《……抽样单》）
        for m in RE_DOC_NO_BARE.finditer(folded):
            if m.group(1) and m.group(1).strip():
                add("DOC_NO", m, 0.85, group=1)
