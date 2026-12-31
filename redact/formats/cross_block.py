"""
r453：跨块/跨段实体腰斩缝合（cross-block entity stitching）。

问题：OOXML 的 collect_blocks / 混合内容的 _collect 按「块」（w:p、a:p、
text:p 等）分组后逐块识别。实体若被硬换行拆在相邻两块（前块尾 + 后块首），
两块各自 find() 都看不到完整实体，必然皆漏（r016 审计 P2 遗留）。

解法（参考 HuggingFace pii_redacter 的 _redact_across_paragraph_breaks）：
相邻块配对拼接重扫 -> 只留严格跨界 span（s < boundary < e）-> 替换落到
两侧各自的坐标区间。本项目在**折叠层**构建窗口（FoldedText 幂等），
省去 raw->folded 反向映射。

安全：
  * 交界两侧必须都是 CJK 且非常用功能字 —— 实体中段不会是「的/了/是/在」；
    中文段落以句读结尾，此预筛天然跳过绝大多数段落对。
  * 只认严格跨界 span，块内完整实体仍走原来的块内 find()。
  * 缝合片段与块内候选重叠时缝合胜（跨块补全是更完整的实体）。
  * 等长硬断言在调用方（redact_blocks / _apply_block）保持。
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from ..engine import Span
from ..textnorm import FoldedText, _is_cjk, strip_separators

# 交界处不允许的功能字（实体内部中段不会用这些字收尾/起首）
_FUNC_CHARS = frozenset("的了是在和与及或为对被把从向到有过也很都还可将该某")
# r453 审计：公文标签词（「送达文书名称」「企业名称」「案件名称」「字号名称」
# 等）跨块拼接时，引擎把「文书名称」「业名称」拼成假人名——标签词不是
# 实体，两侧的任一侧片段落在标签词/常用词表内即放弃缝合。
_STRUCT_WORDS = frozenset({
    "名称", "文书", "企业", "案件", "字号", "单位", "名称", "当事人",
    "送达", "收件", "签字", "盖章", "性别", "民族", "出生", "住所",
    "联系", "电话", "证件", "身份", "营业", "执照", "法定", "代表",
    "经营", "范围", "注册", "统一", "社会", "信用代码", "信用",
    "处理", "决定", "报告", "笔录", "审批", "意见", "告知", "公示",
})

# J1291（J1290 噪声残留根治）：表格「标签单元格｜值单元格」跨块拼接时，拼接
# 候选的左侧片段常是标签词本身或后缀（「拍摄地点或方位」的「方位」、
# 「当 事 人」的「人」）。这类片段不是实体前半截：跨块替换既改坏标签文字
# （方位→江城、当事人→当事京），又经临时映射生成不入主表的复合假名（内含
# 保留结构词「化肥经销部」），审计把该结构词误报为残留（J1290 case_bundle
# 两例）。块尾以这些标签词收尾且左侧片段是其后缀/以之结尾 → 判标签残片。
_LABEL_TAIL_WORDS = frozenset({
    "方位", "地点", "时间", "日期", "事由", "案由", "名称", "姓名", "单位",
    "地址", "住址", "电话", "备注", "说明", "内容", "金额", "数量", "单价",
    "型号", "规格", "序号", "签字", "盖章", "意见", "结果", "依据", "来源",
    "编号", "类别", "范围", "方式", "期限", "当事人", "法定代表人", "负责人",
    "经营者", "执法人员", "见证人", "拍摄人", "拍摄时间", "拍摄地点",
    "证明目的", "受送达人", "被检查单位", "被询问人", "联系电话", "联系地址",
    "身份证号", "证件号码", "统一社会信用代码", "职务", "职业", "民族",
    "性别", "出生日期", "工作单位", "住所", "送达地址", "邮政编码",
    "电子邮箱", "开户银行", "银行账号", "户名", "项目", "标段", "包号",
    "成交金额", "预算金额", "合同金额", "评审专家", "采购人", "代理机构",
    "供应商", "中标人", "联系人", "联系方式", "传真", "网址", "邮箱", "页",
})


def _label_fragment(left_txt: str, tail_plain: str) -> bool:
    """块尾标签词残片判定（J1291）：左侧片段是块尾标签词的后缀或以之结尾。"""
    if not left_txt:
        return False
    for w in _LABEL_TAIL_WORDS:
        if tail_plain.endswith(w) and (w.endswith(left_txt)
                                       or left_txt.endswith(w)):
            return True
    return False


def stitch_spans(folded_a: FoldedText, folded_b: FoldedText,
                 engine, mapping, window: int = 16
                 ) -> Tuple[List[Span], List[Span]]:
    """返回 (块a坐标的左半 spans, 块b坐标的右半 spans)。

    folded_a / folded_b 是相邻两块各自的折叠视图。坐标换算：
      win = FoldedText(tail + head)，boundary = len(tail)；
      win [0, boundary) 对应 folded_a.folded 的 [len(a)-len(tail), len(a))；
      win [boundary, ...) 对应 folded_b.folded 的 [0, ...)。
    """
    ta = folded_a.folded
    tb = folded_b.folded
    if not ta or not tb:
        return [], []
    tail = ta[-window:]
    head = tb[:window]
    if not tail or not head:
        return [], []
    # 交界两侧必须 CJK 且非功能字（含 SEP \x00 时 _is_cjk 为假，天然跳过）
    if not (_is_cjk(tail[-1]) and _is_cjk(head[0])):
        return [], []
    if tail[-1] in _FUNC_CHARS or head[0] in _FUNC_CHARS:
        return [], []
    win = FoldedText(tail + head)
    # 再折叠幂等：长度必须不变，否则坐标不可靠，保守跳过
    if len(win.folded) != len(tail) + len(head):
        return [], []
    # r453 审计：窗口 find 必须用临时映射！实测共享 mapping 会被窗口拼接
    # 出的假实体（「案件名称烟台」）污染，后续块内 find 经
    # _add_known_person_spans 召回产生「案件霖海」类 FP。
    # 临时映射不继承原键（继承也会污染），仅用于本次窗口识别。
    # J768 审计（2026-12-10）：临时映射必须**继承主映射的 session_salt**——
    # 无参 MappingStore() 走 secrets.token_hex 随机盐，缝合腰斩实体的假名
    # 每次运行不同（实测同一「宋 伟」三次得钱娜佳/褚斌飛/杨雪偉），且临时
    # 表用完即弃、假名不入主映射表 → 产物跨次不确定（speed_probe digest
    # 7 个唯一值 FAIL）+ 映射表无法还原（击穿可逆假名可采性基础）。
    # 同盐同键经 _stable_seq 必得同 seq → 缝合假名与主表假名逐字一致，
    # 确定性与可还原性同时恢复；不继承键，r453 防污染语义不变。
    from ..mapping import MappingStore
    _stitch_mapping = MappingStore(
        session_salt=getattr(mapping, "session_salt", ""))
    spans = engine.find(win, _stitch_mapping) or []
    boundary = len(tail)
    left_off = len(ta) - len(tail)
    left: List[Span] = []
    right: List[Span] = []
    win_len = len(win.folded)
    for sp in spans:
        if not (sp.f_start < boundary < sp.f_end):
            continue
        # r453 审计核心判据：真正的腰斩实体在窗口两侧都**不贴边**——
        #   s > 0        ：左片段不是从窗口首（=块尾窗口首）起，排除整块实体
        #   e < win_len  ：右片段不吃到窗口尾（=下一块窗口尾），排除整块实体
        # 实测 FP（「行政处罚决定书」「烟蓬农〔2026〕5号」「备注」）全部
        # 是 s==0 或 e==win_len 的块内完整实体，被窗口拼接误当跨界。
        if sp.f_start <= 0 or sp.f_end >= win_len:
            continue
        k = boundary - sp.f_start
        if k <= 0 or k >= len(sp.text):
            continue
        # r453 审计：任一侧片段是公文标签词/常用词 -> 不是跨块实体
        left_txt = strip_separators(sp.text[:k])
        right_txt = strip_separators(sp.text[k:])
        if (left_txt in _STRUCT_WORDS or right_txt in _STRUCT_WORDS
                or left_txt.endswith(("名称", "文书", "企业", "案件", "字号"))
                or right_txt.startswith(("名称", "文书", "企业", "案件"))):
            continue
        # J1291：左侧片段是块尾标签词后缀（方位/人/名称…）→ 标签残片非实体
        if _label_fragment(left_txt, strip_separators(ta[-12:])):
            continue
        # 块尾若落在公文标签词内部（「案件名|称」「企业名|称」「文书名|称」
        # 「字号名|称」「单位名|称」），跨界候选是标签碎片不是实体。
        # 取交界前更长的窗口上下文判定，避免只看单字误杀真名。
        tail_ctx = strip_separators(ta[max(0, len(ta) - 8):])
        if any(w in tail_ctx[-6:] for w in ("案件", "企业", "文书", "字号",
                                            "单位", "名称", "送达", "地址")):
            # 但上下文含姓名锚（当事人/姓名/被询问人）时仍可能是真跨块人名
            if not any(w in tail_ctx for w in ("当事人", "姓名", "询问人",
                                               "被询问人", "法定代表人")):
                continue
        from ..rules import COMMON_WORDS
        if left_txt in COMMON_WORDS or right_txt in COMMON_WORDS:
            continue
        left.append(Span(f_start=left_off + sp.f_start,
                         f_end=left_off + boundary,
                         type=sp.type, text=sp.text[:k],
                         replacement=sp.replacement[:k],
                         source=(sp.source or "rule") + "+stitch",
                         score=sp.score))
        right.append(Span(f_start=0, f_end=sp.f_end - boundary,
                          type=sp.type, text=sp.text[k:],
                          replacement=sp.replacement[k:],
                          source=(sp.source or "rule") + "+stitch",
                          score=sp.score))
    return left, right


def merge_stitch(spans: Sequence[Span], stitch: Sequence[Span]) -> List[Span]:
    """缝合片段与块内候选重叠时**长者优先**，其余原样保留。

    r453 原口径「缝合优先」假设跨块补全的实体总是更完整——r963 实证
    反例：地址「山东省烟台市蓬莱区南王街道半岛蓝庭2号」（18 字，块内
    完整命中）被缝合窗口的 13 字短匹配（RE_ADDRESS 在 16 字窗口内
    「街道」处提前终止，窗口截掉了「号」无法回溯到完整门牌）挤掉，
    产物残留「道半岛蓝庭2号」。缝合窗口有 16 字硬上限，窗口内的长
    实体匹配必然被截断——**缝合片段不长于块内片段时块内胜**，只有
    缝合严格更长（真腰斩补全）才让位。等长时保持 r453 缝合优先
    （腰斩场景两侧块内各半，行为不变）。
    """
    if not stitch:
        return list(spans)
    # 缝合 span：与重叠块内片段严格更长时丢弃（块内胜）
    kept_stitch = []
    for t in stitch:
        t_len = t.f_end - t.f_start
        max_inner = max((s.f_end - s.f_start for s in spans
                         if not (s.f_end <= t.f_start or s.f_start >= t.f_end)),
                        default=0)
        if max_inner > t_len:
            continue  # 块内严格更长：缝合短匹配让位
        kept_stitch.append(t)
    out = list(kept_stitch)
    for s in spans:
        if any(not (s.f_end <= t.f_start or s.f_start >= t.f_end)
               for t in kept_stitch):
            continue
        out.append(s)
    return out
