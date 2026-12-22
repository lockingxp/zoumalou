# -*- coding: utf-8 -*-
"""默认关闭族规则（J-0334 第二批，自 rules.py::match_rules 拆出）。

  * match_dates_amounts —— DATE 日期族 / AMOUNT 金额族（默认关，
    含出生语境增强与孤立日期块兜底这两条非 DATE 门控路径）
  * match_optional —— PROPERTY_CERT / COORD / PRODUCT / REG_NO 族

拆分依据与等价性口径同 rules_ids。函数内 _doc_id_span_end /
_RE_DOC_ID_LEAD / _AmtNormSpan 为原 match_rules 局部定义原样保留。
"""
from __future__ import annotations

from typing import Callable, List

from . import rx as re  # J995：正则超时防护代理（与门面同源）
from .rules_base import (
    RuleHit,
    _overlaps_any,
    prepare_ranges,
)
from .rules_patterns import (
    PRODUCT_CATEGORY_WORDS,
    RE_AMOUNT,
    RE_AMOUNT_CN,
    RE_AMOUNT_INTL,
    RE_COORD_CN,
    RE_COORD_LABELED,
    RE_COORD_PAIR,
    RE_DATE,
    RE_DATE_COMPACT,
    RE_DATE_EN,
    RE_DATE_RANGE,
    RE_DATE_YM,
    RE_PROPERTY_CERT,
    _CN_NUMERAL_RE,
    _HOTLINE_RE,
    _PROPERTY_KEYWORDS,
    _QTY_EXPR_RE,
    _RE_DRUG_APPROVAL_NO,
    _RE_LICENSE_NO,
    _RE_PRODUCT_CHEM,
    _RE_PRODUCT_DICT,
    _RE_PRODUCT_FORMULATION,
    _RE_PRODUCT_QUOTED,
    _RE_RECORD_NO,
    _RE_REG_NO,
    _SECURITY_SEGMENTS,
    _is_valid_compact_date,
)


def match_dates_amounts(folded: str, cfg, enabled, has_digit, add: Callable) -> None:
    """日期/金额族（原 match_rules 日期~中文大写金额段）。"""
    # --- 日期 / 金额 / 账号（默认关闭）
    if has_digit and "DATE" in enabled:
        # r006：时间段与紧凑日期是更长的 DATE 形态，必须先于 RE_DATE
        # 登记（同区间仲裁高分/长实体优先，RE_DATE 的子串命中被吸收）。
        for m in RE_DATE_RANGE.finditer(folded):
            add("DATE", m, 0.56)
        for m in RE_DATE_COMPACT.finditer(folded):
            if _is_valid_compact_date(m.group(1)):
                add("DATE", m, 0.56, group=1)
        for m in RE_DATE.finditer(folded):
            add("DATE", m, 0.55)
        # r150：英文日期格式——December 5, 2026 / 2026-12-05
        for m in RE_DATE_EN.finditer(folded):
            add("DATE", m, 0.55)
        # r008（r007 审计 P2）：年月变体（无日）——「自2025年4月至2026年
        # 2月02日」的起始年月原只认全格式，行为期间被拆成一半真一半假。
        # RE_DATE_YM 自带「后跟日」负前瞻（全格式由 RE_DATE 整段覆盖），
        # 此处开放到通用 DATE 语境；出生语境 0.95 增强分支保持不变，
        # 同区间仲裁按高分胜出。
        for m in RE_DATE_YM.finditer(folded):
            add("DATE", m, 0.55)

    # 出生日期上下文增强（Presidio ContextEnhancer 思路）：PIPL 将出生日期
    # 列为敏感个人信息，日期附近出现「出生/生日」语境词时默认高置信识别
    # （不受 DATE 可选开关限制）；同区间可选 DATE 候选（0.55）会被仲裁按
    # 高分胜出合并，不会重复脱敏。出生年月（无日）仅在出生语境下识别。
    # 窗口取 ±12：真实写法中语境词紧邻日期；过宽会把相邻事件日期误卷入。
    # 性能：绝大多数段落没有出生语境词，先用 C 层 `in` 预筛，
    # 避免每段都白跑两遍日期正则（match_rules 是每段都会调用的热路径）。
    # 日期正则必含数字，has_digit 门控同向安全。
    if has_digit and ("出生" in folded or "生日" in folded or "诞" in folded):
        for m in RE_DATE.finditer(folded):
            ctx = folded[max(0, m.start() - 12): m.end() + 12]
            if any(k in ctx for k in ("出生", "生日", "诞")):
                add("DATE", m, 0.95)
        for m in RE_DATE_YM.finditer(folded):
            ctx = folded[max(0, m.start() - 12): m.end() + 12]
            if any(k in ctx for k in ("出生", "生日", "诞")):
                add("DATE", m, 0.95)
    # r410（P1，r002 审计）：孤立日期块兜底。表格 cell 常把出生日期单独成块
    # （w:t 独立一节），语境词「出生日期」落在相邻块 → 上面的语境增强失效、
    # 通用 DATE（0.55）又默认关闭 → 两头落空、真值残留（实测审批表
    # 「出生日期1978.10.28」与同句身份证假值出生段自相矛盾）。
    # 整块 strip 后**完全**等于一个标准日期串时按高置信 DATE 处理：独立成段
    # 的 10 位日期在案卷语境几乎必然是出生/文书日期；版本号（1.2.3）不满足
    # 4 位年份、编号不会整段只有日期，fullmatch 约束下误伤面极小。
    if has_digit:
        _s = folded.strip()
        if _s and len(_s) <= 14 and RE_DATE.fullmatch(_s):
            for m in RE_DATE.finditer(folded):
                add("DATE", m, 0.95)
    def _doc_id_span_end(text, start):
        """编号串终点：从 start 吞数字/斜杠/连字符/点号，遇汉字或空白止。"""
        i = start
        while i < len(text) and text[i] in "0123456789/-.":
            i += 1
        return max(i, start + 1)

    # r627：编号类引导词（无货币标记的短数字不是金额）
    _RE_DOC_ID_LEAD = re.compile(r"(?:索引号|文号|编号|代码|序号|No\.?)[：:\s]*")

    if has_digit and "AMOUNT" in enabled:
        # r136：公式变形模式下，两位数字的短金额（如「40 元」「0.5 元」）
        # 也需要参与同一公式，否则同案卷只剩长金额、比例无从核对。
        # 仅在显式开启该模式时放宽，且必须带小数点或货币/单位标记，
        # 避免把裸页码「12」、序号「3」误判成金额；默认链路行为不变
        #（AMOUNT 默认关闭，本分支默认根本不执行）。
        formula_mode = bool(getattr(cfg, "formula_transform", False))
        # r006：数量表达式区间（件x120=120）与日期形态数字对 AMOUNT 跳过
        qty_ranges = prepare_ranges(
            [(m.start(), m.end()) for m in _QTY_EXPR_RE.finditer(folded)])
        # r006：公共服务热线区间（无货币标记时跳过）
        hot_ranges = prepare_ranges(
            [(m.start(), m.end()) for m in _HOTLINE_RE.finditer(folded)])
        # r627：编号串区间——引导词起，吞数字/斜杠/连字符/点号，止于汉字
        # 或空白；与 AMOUNT 候选重叠即跳过（覆盖 325/2017-02253 全串）。
        doc_id_ranges = prepare_ranges([
            (m.start(), _doc_id_span_end(folded, m.end()))
            for m in _RE_DOC_ID_LEAD.finditer(folded)])
        for m in RE_AMOUNT.finditer(folded):
            txt = m.group(0).strip()
            digits = re.sub(r"\D", "", txt)
            _has_currency = any(k in txt for k in ("元", "万", "圆", "块", "¥", "￥"))
            # r636（网络语料大样本）：百分比值不是金额——「日均值16.98%」
            # 「上涨9.54%」的裸小数被收键，产物原文保留、审计按键报残留；
            # 紧跟 % 的无货币标记候选一律跳过（带元/万等照常）。
            if not _has_currency and folded[m.end():m.end() + 1] == "%":
                continue
            if qty_ranges and _overlaps_any(m.start(), m.end(), qty_ranges):
                continue
            # r150：国际货币格式——$100 / €100 / 100 USD / 100 RMB
            # r627：编号类引导词后的短数字（索引号：325/2017-02253）不是
            # 金额——无货币标记且左邻命中引导词即跳过；带元/万等照常。
            if not _has_currency and doc_id_ranges and _overlaps_any(
                    m.start(), m.end(), doc_id_ranges):
                continue
            # r006：热线号（12345/12315/110 等）非金额——无货币标记即跳过
            if not _has_currency and hot_ranges and _overlaps_any(
                    m.start(), m.end(), hot_ranges):
                continue
            # r670（standing 旧账③）：品名表数量单元格的零值不是金额——
            # 「数量：0.00」「含量：0.00%」的 0.00 是数值单元格（r117 取舍落地），
            # 左邻数量语境词（数量/含量/总数量/净含量/毛重/件数/箱数）且值为
            # 零形态（0.00/0.0/0.000）→ 跳过；金额语境（罚款0.00元）带元照常。
            if (not _has_currency and re.fullmatch(r"0(?:\.0+)?", txt)
                    and any(_q in folded[max(0, m.start() - 6):m.start()]
                           for _q in ("数量", "含量", "净含量", "毛重",
                                     "件数", "箱数"))):
                continue
            # r006：无货币标记的 4 位年份（2025）与 8 位合法紧凑日期
            # （20250630）不是金额——排除（带元/万/¥ 标记者照常）。
            if not _has_currency:
                if len(digits) == 8 and _is_valid_compact_date(digits):
                    continue
                if len(digits) == 4 and (digits.startswith("19")
                                         or digits.startswith("20")):
                    continue
                # r432：无货币标记的 6 位证券段位码不是金额——留给
                # SECURITY_CODE 联动判定（纯行情保留、联动卷替换）。
                if len(digits) == 6 and digits[:2] in _SECURITY_SEGMENTS:
                    continue
            if len(digits) >= 3:
                add("AMOUNT", m, 0.50)
            elif formula_mode and len(digits) >= 2 and (
                    "." in txt
                    or any(k in txt for k in ("元", "圆", "块", "¥", "￥"))):
                # r019 审计 F006 记档：1~2 位小额（零售价7元/货值66元）
                # 默认全漏。收编需打破 r444 门控（「货值 40 元」空格形态
                # 在折叠层与「40元」不可区分），架构限制，维持 formula
                # 专属；待 raw 层改造后再收编。
                add("AMOUNT", m, 0.50)
    # r150：国际货币格式——$100 / €100 / 100 USD / 100 RMB
    # 需有货币符号或货币代码（防裸数字误报）
    if "AMOUNT" in enabled:
        for m in RE_AMOUNT_INTL.finditer(folded):
            txt = m.group(0).strip()
            if any(k in txt for k in ("$", "€", "£", "₹",
                    "USD", "EUR", "GBP", "JPY", "CNY", "RMB",
                    "HKD", "AUD", "CAD", "CHF", "SGD", "KRW", "INR")):
                add("AMOUNT", m, 0.55)
    # r435（r009 审计 P1）：中文大写金额通道（无 ASCII 位，独立扫描；
    # 须含大写数字防「万元」单位词误伤）。
    if "AMOUNT" in enabled and _CN_NUMERAL_RE.search(folded):
        for m in RE_AMOUNT_CN.finditer(folded):
            if _CN_NUMERAL_RE.search(m.group(0)):
                add("AMOUNT", m, 0.50)
        # J854（J-0294）：跨行中文大写金额补召——r632 同范式。md 文书
        # 排版换行把大写金额打断（「伍万玖仟陆\n佰元整」），RE_AMOUNT_CN
        # 字符类不含换行整串不命中，罚款/赔偿大写金额原样残留（J853
        # 噪声轮 P1 实证：case4 两条全为跨行形态）。仅在 folded 含换行
        # 时构造去换行视图补召，只登记「原文区间含换行」的新候选；
        # 替身 match 的 group(0) 用 folded 原文区间（坐标一致）。
        if "\n" in folded:
            _amt_chars, _amt_pos = [], []
            for _i, _ch in enumerate(folded):
                if _ch in "\r\n":
                    continue
                _amt_chars.append(_ch)
                _amt_pos.append(_i)
            _amt_norm = "".join(_amt_chars)

            class _AmtNormSpan:
                def __init__(self, text, s, e):
                    self._t, self._s, self._e = text, s, e

                def group(self, _n=0):
                    return self._t

                def start(self, _n=0):
                    return self._s

                def end(self, _n=0):
                    return self._e

                def span(self, _n=0):
                    return (self._s, self._e)

            for _m in RE_AMOUNT_CN.finditer(_amt_norm):
                _s0, _e0 = _m.span()
                _s, _e = _amt_pos[_s0], _amt_pos[_e0 - 1] + 1
                if "\n" not in folded[_s:_e]:
                    continue  # 普通形态已由主路径覆盖
                if not _CN_NUMERAL_RE.search(_m.group(0)):
                    continue
                add("AMOUNT", _AmtNormSpan(folded[_s:_e], _s, _e), 0.50)


def match_optional(folded: str, enabled, has_digit, add: Callable, hits: List[RuleHit]) -> None:
    """权属证书/经纬度/产品名/登记证号（原 match_rules 权属证书~许可证号段）。"""
    # --- 权属证书编号（可选，默认关；r60）
    #     关键词 C 层预筛：无证书类词的段不跑正则（match_rules 热路径）。
    if has_digit and "PROPERTY_CERT" in enabled and any(
        k in folded for k in _PROPERTY_KEYWORDS
    ):
        for m in RE_PROPERTY_CERT.finditer(folded):
            s, e = m.span()
            # 左收缩：证名路径可能途经「证书为/权证为」等连接字（为/的/是/有），
            # 收缩到最后一个连接字之后，只留证书名本体；收缩失败（本体不再
            # 含关键词+「第+流水号」锚）则放弃收缩保留原区间。
            name = folded[s:e]
            cuts = [name.rfind(w) for w in ("为", "的", "是", "有", "持")]
            cut = max(cuts)
            if cut > 0:
                cand = name[cut + 1:]
                if any(k in cand for k in _PROPERTY_KEYWORDS) and re.search(
                    r"第\s*\d{4,}", cand
                ):
                    s += cut + 1
            hits.append(RuleHit("PROPERTY_CERT", s, e, folded[s:e], 0.85))

    # --- 经纬度坐标（可选，默认关；个保法「行踪轨迹」；r60）
    if has_digit and "COORD" in enabled:
        for m in RE_COORD_CN.finditer(folded):
            add("COORD", m, 0.88)
        for m in RE_COORD_PAIR.finditer(folded):
            add("COORD", m, 0.85)
        # 标签写法：必须一纬一经成对（一个纬度 + 一个经度）才收
        for m in RE_COORD_LABELED.finditer(folded):
            if {m.group(1), m.group(3)} == {"纬度", "经度"}:
                # 数值合法性：纬 0-90 / 经 0-180（含标签对调的两种顺序）
                lat = float(m.group(2)) if m.group(1) == "纬度" else float(m.group(4))
                lon = float(m.group(4)) if m.group(1) == "纬度" else float(m.group(2))
                if lat <= 90 and lon <= 180:
                    add("COORD", m, 0.85)

    # --- r488 产品名（默认关；假名类别保真） ---
    if "PRODUCT" in enabled:
        # A) 引号品牌名 + 邻接品类词：「草克星」除草剂——品类词编码进
        # category 驱动假名池（农药假名仍是农药名）。
        for m in _RE_PRODUCT_QUOTED.finditer(folded):
            brand = m.group(1)
            if not brand:
                continue
            category = PRODUCT_CATEGORY_WORDS.get(m.group(2), "通用")
            s, e = m.span(1)
            hits.append(RuleHit("PRODUCT", s, e, brand, 0.9, category=category))
        # B) 涉案高频物品词典直接命中（category 留空——生成器按文本自检，
        # 「鲫鱼」含鱼字自动归水产池）。
        for m in _RE_PRODUCT_DICT.finditer(folded):
            hits.append(RuleHit("PRODUCT", m.start(), m.end(), m.group(1), 0.88))
        # C) r563：剂型词右锚定——「0.5%氯吡脲可溶液剂」型（浓度%+成分名
        # +剂型尾），成分名无法穷举靠剂型词右锚定。category 按剂型映射
        # （水溶肥料/肥类→肥料，其余剂型→农药），假名品类保真。over-mask
        # 方向安全（剂型词是专业术语，日常文本罕见）。
        for m in _RE_PRODUCT_FORMULATION.finditer(folded):
            brand = m.group(1)
            if not brand or len(brand) < 3:
                continue
            cat = "肥料" if "肥料" in brand else "农药"
            hits.append(RuleHit("PRODUCT", m.start(1), m.end(1), brand,
                                0.85, category=cat))
        # C2) r563：化学浓度路——浓度%+成分名+化学尾字（无剂型尾的
        # 「18%d-柠檬烯」「链霉素」型），浓度必选防「酸/酮」日常高频误伤。
        for m in _RE_PRODUCT_CHEM.finditer(folded):
            brand = m.group(1)
            if not brand or len(brand) < 4:
                continue
            hits.append(RuleHit("PRODUCT", m.start(1), m.end(1), brand,
                                0.85, category="农药"))

    # --- r488 登记证号/备案号/许可证号（默认关；同形态假名） ---
    if has_digit and "REG_NO" in enabled:
        for m in _RE_REG_NO.finditer(folded):
            add("REG_NO", m, 0.9, group=1)
    if has_digit and "RECORD_NO" in enabled:
        for m in _RE_RECORD_NO.finditer(folded):
            add("RECORD_NO", m, 0.9, group=1)
    if has_digit and "LICENSE_NO" in enabled:
        for m in _RE_LICENSE_NO.finditer(folded):
            add("LICENSE_NO", m, 0.9, group=1)
        # r559：药品批准文号（国药准字H/Z/S+8位）——固定前缀形态，
        # 值部分（H37021948）收治，前缀「国药准字」保留（无个人信息）。
        for m in _RE_DRUG_APPROVAL_NO.finditer(folded):
            add("LICENSE_NO", m, 0.95, group=2)
