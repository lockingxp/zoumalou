# -*- coding: utf-8 -*-
"""证件/金融/执法编号识别族（J-0334 第二批，自 rules.py::match_rules 拆出）。

  * match_ids     —— ID_CARD / USCC / BANK_CARD / OFFICER_ID
  * match_id_ctx  —— PASSPORT / 证件号族补全 / 竞品实体对照（语境锚定）

拆分依据：自包含族——仅依赖门控变量、enabled 集合、命中入口 add 与
hits 列表，签名显式注入，代码逐字搬迁；行为逐位等价由 digest 门禁
锁定（工程工具链/_digest_match_rules.py，5801 段）。
"""
from __future__ import annotations

from typing import Callable, List

from . import rx as re  # J995：正则超时防护代理（与门面同源）
from .rules_base import (
    RuleHit,
    _clean,
)
from .validators import (
    is_valid_iban,
    is_valid_id_card,
    is_valid_uscc,
    luhn_ok,
    plausible_officer_id,
)
from .rules_patterns import (
    RE_BANK_CARD,
    RE_BANK_CARD_SP,
    RE_BUSINESS_REG,
    RE_CUSTOMS_NO,
    RE_DRIVER_LICENSE,
    RE_HOME_PERMIT,
    RE_IBAN,
    RE_ID_CARD,
    RE_ID_CARD_15,
    RE_IMEI,
    RE_MAC,
    RE_MEDICAL_ID,
    RE_MED_INST,
    RE_MILITARY_ID,
    RE_OFFICER_ID_BARE,
    RE_OFFICER_ID_CTX,
    RE_ORG_CODE,
    RE_PASSPORT,
    RE_PHONE_MOBILE,
    RE_PROFESSIONAL_ID,
    RE_TAX_ID,
    RE_USCC,
    RE_VIN,
    _BUSINESS_REG_CTX_RE,
    _CUSTOMS_NO_CTX_RE,
    _DRIVER_LICENSE_CTX_RE,
    _HOME_PERMIT_CTX_RE,
    _ID15_CTX_RE,
    _IMEI_CTX_RE,
    is_valid_id_card_15,
    _MAC_CTX_RE,
    _MEDICAL_ID_CTX_RE,
    _MED_INST_CTX_RE,
    _MILITARY_ID_CTX_RE,
    _ORG_CODE_CTX_RE,
    _PASSPORT_CTX_RE,
    _PROFESSIONAL_ID_CTX_RE,
    _TAX_ID_CTX_RE,
    _VIN_CTX_RE,
)


def match_ids(folded: str, cfg, enabled, has_digit, add: Callable, hits: List[RuleHit]) -> None:
    """身份证/统一社会信用代码/银行卡/执法证号（原 match_rules 身份证~执法证号段）。"""
    # --- 身份证（校验位）
    if has_digit and "ID_CARD" in enabled:
        _id_hits = list(RE_ID_CARD.finditer(folded))
        # J-0204：扫描件 OCR 常把 0 读成 O/Q/D、1 读成 l/I 等，原串不匹配
        # 纯数字正则。仅当原串**没有任何合法证件号命中**且含混淆字符时，
        # 用等长归一化串兜底再跑一次——span 位置一一对应，不破坏等长替换。
        if not _id_hits:
            from .ocr_confusable import has_confusable as _has_conf
            from .ocr_confusable import normalize_for_detection as _norm_conf
            if _has_conf(folded):
                _norm = _norm_conf(folded)
                _id_hits = list(RE_ID_CARD.finditer(_norm))
        for m in _id_hits:
            raw = _clean(m.group(0))
            from .ocr_confusable import normalize_for_detection as _norm_raw
            if is_valid_id_card(_norm_raw(raw)):
                add("ID_CARD", m, 1.0)
            else:
                # r86：校验位不过的 18 位号不再静默丢弃。
                # 业界通行做法是「降级为疑似 + 人工复核」而不是直接放过：
                # 格式全对但校验位错的，可能是手写笔误/历史录入错误，也可能是
                # 订单号/内部工号这类长数字——两种情况都不能由程序替人拍板。
                # 这里只产出「疑似」候选：engine 会把它单独收进疑似清单，
                # **不参与替换**（原文保持不动），由人工核对后决定。
                # r362：loose_detection 开启时，若号码左邻是明确证件语境词
                # （身份证号/公民身份号码等），视为确系证件号并强制替换——
                # 这类位置几乎不可能是订单号，残留完整号码风险更高。
                ctx = folded[max(0, m.start() - 12): m.start()]
                if (getattr(cfg, "loose_detection", False)
                        and re.search(r"身份证|公民身份|身份证件|身份号码", ctx)):
                    add("ID_CARD", m, 0.80)
                else:
                    add("ID_CARD_SUSPECT", m, 0.45)

        # 15 位旧版身份证：格式+区划合法，且需证件语境词（无校验位，防流水号误伤）
        for m in RE_ID_CARD_15.finditer(folded):
            raw = _clean(m.group(1))
            if not is_valid_id_card_15(raw):
                # 同样降级为疑似：15 位无校验位，格式对但区划/日期不合法的，
                # 可能是一串流水号，也可能是旧证号写错——交给人看。
                add("ID_CARD_SUSPECT", m, 0.45, group=1)
                continue
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _ID15_CTX_RE.search(ctx):
                add("ID_CARD", m, 0.90, group=1)

    # --- 统一社会信用代码（校验位）
    if has_digit and "USCC" in enabled:
        # r948：滑动重扫。折叠删字母间空白后标签与值胶连（"USCC 9126..." ->
        # "USCC9126..."），RE_USCC 会从标签尾部错配出 18 字符窗（如
        # "CC912699642CBMFQU8"），校验失败后 finditer 直接跳到错配窗口末尾，
        # 真值起点永远轮不到匹配（blind3 USCC 漏 12/24 的主因）。
        # 改为失败窗口右移 1 字符重试，pos 单调递增保证有界。
        pos = 0
        while True:
            m = RE_USCC.search(folded, pos)
            if not m:
                break
            raw = _clean(m.group(0))
            # GB32100：首两位为登记管理部门/机构类别，必为数字。折叠胶连时
            # 滑动窗会从标签尾部起配（如 "C91118106J4FTDBBBK"），约 1/31 概率
            # 恰过校验——首字数字约束直接排除这类移位窗（真值必 9/1/5 开头）。
            ok = is_valid_uscc(raw) and raw[0].isdigit()
            if ok and raw.isdigit():
                # 纯数字 18 位串约 1/31 概率碰过 GB32100 校验（借鉴 Presidio
                # 上下文增强：弱形态命中必须有上下文背书）。真实 USCC 第 9 位
                # 起为组织机构代码、几乎必含字母，不受影响；纯数字候选要求
                # 附近有信用代码类关键词。
                ctx = folded[max(0, m.start() - 25): m.end() + 25]
                ok = any(k in ctx for k in ("信用代码", "纳税人", "纳税识别", "执照", "统一社会"))
            if ok:
                add("USCC", m, 1.0)
                pos = m.end()
            else:
                pos = m.start() + 1

    # --- 银行卡号（Luhn）
    if has_digit and "BANK_CARD" in enabled:
        for m in RE_BANK_CARD.finditer(folded):
            if luhn_ok(m.group(0)):
                add("BANK_CARD", m, 0.95)
                continue
            # r952 折叠粘连回退：账号与后续金额（0.00 / 11,612,845.72）在
            # 折叠文本粘连（折叠删空格），贪婪匹配出的 19 位串 Luhn 必败，
            # finditer 非重叠扫描会跳过其内部 13~17 位真账号（r952 实测：
            # 17 位农行专户整串漏识别=P0 残留）。仅当匹配串右侧紧跟金额
            # 分隔符（. 或 ,）时逐级截短重试 Luhn，PASS 即收——校验标准
            # 不放松，只修复「粘连导致整串跳过」。
            s0, e0 = m.span()
            if e0 < len(folded) and folded[e0] in ".,":
                full = m.group(0)
                for keep in range(len(full) - 1, 12, -1):
                    frag = full[:keep]
                    if luhn_ok(frag):
                        hits.append(
                            RuleHit("BANK_CARD", s0, s0 + keep, frag, 0.95))
                        break
        # r70：空格/间隔号分组变体（OCR 扫描件）
        for m in RE_BANK_CARD_SP.finditer(folded):
            raw = _clean(m.group(0))
            if not luhn_ok(raw):
                continue
            # 18 位身份证恰好落在 13~19 位区间，可能同时满足本变体形状；
            # 若本身是合法身份证则让 ID_CARD 独占，避免双标（见身份证分支）。
            if len(raw) == 18 and is_valid_id_card(raw):
                continue
            add("BANK_CARD", m, 0.95)
        # r948：IBAN（ISO 13616，BANK_CARD 族的字母形态）。blind3 漏 9/9——
        # 产品原先只有纯数字卡规则。folded 删字母间空白后标签/前后词与值
        # 胶连成连续 run（"throughIBANNL25VPKK4975986661settles"），真值
        # 起点与终点都未必对齐 run 边界，故在 run 内枚举「2 字母+2 数字」
        # 对齐点、向后试 15~34 定长窗，mod-97 通过才收（校验即截断）。
        class _IbanSpan:
            __slots__ = ("_t", "_s", "_e")

            def __init__(self, t, s, e):
                self._t, self._s, self._e = t, s, e

            def group(self, _n=0):
                return self._t

            def span(self, _n=0):
                return (self._s, self._e)

        _iban_until = -1  # 已收窗口的 folded 终点：跳过其内部对齐点防重叠
        for _m in RE_IBAN.finditer(folded):
            _run = _m.group(0)
            _n = len(_run)
            for _s0 in range(0, _n - 14):
                if not (_run[_s0].isalpha() and _run[_s0 + 1].isalpha()
                        and _run[_s0 + 2].isdigit() and _run[_s0 + 3].isdigit()):
                    continue
                _abs = _m.start() + _s0
                if _abs < _iban_until:
                    continue
                # 从长到短试：真值是最长合法窗（短前缀约 1/97 概率碰过
                # mod-97，先短后长会把真值尾部截在外面）。
                for _L in range(min(34, _n - _s0), 14, -1):
                    _cand = _run[_s0:_s0 + _L]
                    if is_valid_iban(_cand):
                        add("BANK_CARD", _IbanSpan(_cand, _abs, _abs + _L), 0.95)
                        _iban_until = _abs + _L
                        break

    # --- 执法证号：上下文优先
    if has_digit and "OFFICER_ID" in enabled:
        for m in RE_OFFICER_ID_CTX.finditer(folded):
            # r779 落地4：格式合理性门控（排除全同/等差噪声号）
            if not plausible_officer_id(_clean(m.group(1))):
                continue
            add("OFFICER_ID", m, 0.96, group=1)
        # 裸号兜底：11 位数字且窗口内有"执法"字样
        for m in RE_OFFICER_ID_BARE.finditer(folded):
            raw = _clean(m.group(1))
            # 排除手机号（1[3-9] 开头的 11 位）：它们应判为电话而非执法证号
            if RE_PHONE_MOBILE.fullmatch(raw):
                continue
            # r779 落地4：格式合理性门控
            if not plausible_officer_id(raw):
                continue
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if "执法" in ctx or "证号" in ctx or "证件" in ctx:
                add("OFFICER_ID", m, 0.90, group=1)


def match_id_ctx(folded: str, enabled, has_digit, has_alnum, add: Callable) -> None:
    """护照/证件号补全/竞品对照（原 match_rules 护照~竞品段，全部语境锚定）。"""
    # --- 护照/通行证（字母+8 位数字，需证件语境词守卫）
    if has_digit and "PASSPORT" in enabled:
        for m in RE_PASSPORT.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _PASSPORT_CTX_RE.search(ctx):
                add("PASSPORT", m, 0.85, group=1)

    # --- 证件号族补全（J-0205/J-0192，均需证件语境词守卫防流水号误报）
    # 上下文窗口取 ±25 字，与护照同口径；各类型默认关（OPTIONAL_ENTITIES），
    # 不影响默认产物字节（e2e digest 零变化）。
    if has_digit and "DRIVER_LICENSE" in enabled:
        for m in RE_DRIVER_LICENSE.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _DRIVER_LICENSE_CTX_RE.search(ctx):
                add("DRIVER_LICENSE", m, 0.82, group=1)
    if has_alnum and "TAX_ID" in enabled:
        for m in RE_TAX_ID.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _TAX_ID_CTX_RE.search(ctx):
                add("TAX_ID", m, 0.80, group=1)
    if has_digit and "MEDICAL_ID" in enabled:
        for m in RE_MEDICAL_ID.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _MEDICAL_ID_CTX_RE.search(ctx):
                add("MEDICAL_ID", m, 0.78, group=1)
    if has_alnum and "PROFESSIONAL_ID" in enabled:
        for m in RE_PROFESSIONAL_ID.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _PROFESSIONAL_ID_CTX_RE.search(ctx):
                add("PROFESSIONAL_ID", m, 0.80)

    # --- 竞品实体字典对照补齐（J-0163，全部需语境词守卫防误报）
    # MAC 形态自带分隔符，误报极低但仍要求网络语境；其余纯数字/字母串一律语境锚定。
    if has_alnum and "MAC" in enabled:
        for m in RE_MAC.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _MAC_CTX_RE.search(ctx):
                add("MAC", m, 0.85, group=1)
    if has_alnum and "VIN" in enabled:
        for m in RE_VIN.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _VIN_CTX_RE.search(ctx):
                add("VIN", m, 0.82, group=1)
    if has_digit and "IMEI" in enabled:
        for m in RE_IMEI.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _IMEI_CTX_RE.search(ctx):
                add("IMEI", m, 0.80, group=1)
    if has_alnum and "MILITARY_ID" in enabled:
        for m in RE_MILITARY_ID.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _MILITARY_ID_CTX_RE.search(ctx):
                add("MILITARY_ID", m, 0.85, group=1)
    if has_alnum and "ORG_CODE" in enabled:
        for m in RE_ORG_CODE.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _ORG_CODE_CTX_RE.search(ctx):
                add("ORG_CODE", m, 0.80, group=1)
    if has_digit and "BUSINESS_REG" in enabled:
        for m in RE_BUSINESS_REG.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _BUSINESS_REG_CTX_RE.search(ctx):
                add("BUSINESS_REG", m, 0.80, group=1)
    if has_digit and "HOME_PERMIT" in enabled:
        for m in RE_HOME_PERMIT.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _HOME_PERMIT_CTX_RE.search(ctx):
                add("HOME_PERMIT", m, 0.80, group=1)
    if has_digit and "CUSTOMS_NO" in enabled:
        for m in RE_CUSTOMS_NO.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _CUSTOMS_NO_CTX_RE.search(ctx):
                add("CUSTOMS_NO", m, 0.80, group=1)
    if has_alnum and "MED_INST" in enabled:
        for m in RE_MED_INST.finditer(folded):
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _MED_INST_CTX_RE.search(ctx):
                add("MED_INST", m, 0.78, group=1)
