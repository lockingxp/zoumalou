"""
正则规则库 + 校验位算法。

要点：
  * 所有正则都跑在「折叠文本」上 —— 字符之间统一允许 `[\\x00\\-]?`，
    因此 "张  伟"、"5101 0419 8801 0112 34"、"138-0013-8000" 全部自动容错。
  * 带校验位的类型（身份证 / 统一社会信用代码 / 银行卡）用校验算法过滤，
    这是把误报压到可用户级的关键。
  * 执法证号用「上下文关键词优先 + 裸号兜底」两级，与手机号做消歧。
"""

from __future__ import annotations

from . import rx as re  # J995（J-0359）：正则超时防护代理（regex 引擎+60s timeout）
from typing import List, Optional, Tuple

from .dictionary import (
    ADDR_SUFFIX_RE,
    _PROVINCE_CODES,
    _valid_birth_date,
    ADDR_VILLAGE_ORIENT_RE,
    ADDR_TAIL_CHARS,
    CASE_PROC_CHARS,
    COMPOUND_SURNAMES,
    GIVEN_CHARS_1,
    GIVEN_WORDS_2,
    JUDICIAL_STOPWORDS,
    JUDICIAL_POSITION_WORDS,
    NAME_DOT,
    is_minority_translit_name,
    OFFICER_ID_KEYWORDS,
    ORG_SUFFIXES,
    PERSON_BLOCK_WORDS,
    PERSON_FORBIDDEN_CHARS,
    PERSON_TAIL_OK,
    POSITION_WORDS,
    SURNAMES,
)
from .textnorm import cn_digits_to_arabic

# r480：人名过滤/词表段已迁至 rules_person.py；显式 __all__ 保证
# 门面 re-export 全部 44 个符号（含下划线内部符号，测试直接引用）。
# ⚠️ 导入顺序约定（r483 审计 P2）：三门面子模块（rules_person/
# rules_patterns/rules_role）反向 import 门面符号，构成受控循环——
# 必须**先 import redact.rules**（或经 engine/pipeline 间接加载），
# 禁止直接 `import redact.rules_patterns` / `rules_role`（会以部分
# 初始化的门面状态炸 NameError / 静默丢符号）。现网全部经门面导入，
# 无触发路径；新代码一律 `from redact.rules import X`。
from .rules_person import *  # noqa: F401,F403
from .public_figures import is_public_org  # noqa: E402  r947 公开机构白名单



# r942（J-0321 第 1 批）：校验位算法族已迁至 validators.py（纯函数、无状态、
# 有独立测试）；此处转发 re-export 保持对外 API 零变化（测试直接引用这些符号）。
from .validators import *  # noqa: F401,F403,E402
from .validators import (  # noqa: F401  # 显式补下划线符号（* 不导出下划线名）
    _ID_WEIGHTS, _ID_CHECK, _PROVINCE_CITY_CODES,
    _RE_NON_ID, _RE_NON_USCC, _RE_ID_SHAPE, _RE_NON_DIGIT,
)

# r481：正则段已迁至 rules_patterns.py；r491 修误导性注释——
# 原「_PROVINCE_CODES/_valid_birth_date 已定义后 re-export 无循环」
# 是错的：rules_patterns 反向 import 门面时 re-export 尚未完成。
# 两符号已下沉 dictionary，此处 re-export 恢复真单向。
from .rules_patterns import *  # noqa: F401,F403,E402
from .dictionary import (ORG_INDUSTRY_PREFIX_BLOCK,  # noqa: E402  J986 行业词锚注
                         ORG_INDUSTRY_BRAND_CHARS)





# r943（J-0321 第 2 批）：机构/地址命中后处理族已迁至 rules_postprocess.py
# （纯文本进/文本出，r005/r007/r008 系列锁定行为）；此处转发 re-export
# 保持对外 API 零变化（match_rules 与测试直接引用这些符号）。
# ⚠️ 本转发必须位于 rules_person/rules_patterns import 之后（受控循环约束，
# 见文件头 r483 注释）——rules_postprocess 反向依赖两者。
from .rules_postprocess import *  # noqa: F401,F403,E402
from .rules_accounts import (  # noqa: E402  J-0334：账号/主机五族拆分
    match_accounts_secrets,
    match_social_idno_host,
)

# J-0334 第二批：号码/联系/案号/默认关族拆分（自包含、无闭包共享，
# digest 门禁锁 5801 段输出逐位不变；新模块经 rules_base/rules_patterns/
# validators 单向导入，不加深既有受控循环）
from .rules_ids import match_id_ctx, match_ids  # noqa: E402
from .rules_contact import match_contact  # noqa: E402
from .rules_case import match_case  # noqa: E402
from .rules_optional import match_dates_amounts, match_optional  # noqa: E402

# J-0334 第三批：机构/地址/人名闭包三族拆分（_emit_org 闭包随族整体下沉，
# digest 门禁锁 5801 段输出逐位不变；rules_person_scan 对 rules_role 函数级
# 延迟导入，避免门面初始化中段触发其部分初始化）。下列名字同时承担门面
# re-export 契约（tests 历史上直接从门面引用）。
from .rules_org import (  # noqa: E402,F401
    _ORG_LIST_SUFFIXES,
    _ORG_MINISTRY_NAMES,
    _org_list_swallow,
    _org_trim_tail_start,
    match_org,
)
from .rules_addr import (  # noqa: E402,F401
    _ADDR_ANCHOR_RE,
    _ADDR_PRIVACY_RE,
    _ADDR_PRIVACY_STRONG,
    _DIV_CHAIN_RE,
    _DIV_PRONOUN_RE,
    _DIV_SINGLE_BLOCK,
    _DIV_SINGLE_RE,
    _GROUP1_DIV_RE,
    _VILLAGE_COMMON,
    _VILLAGE_RE,
    _addr_anchor_near,
    match_address,
)
from .rules_person_scan import (  # noqa: E402,F401
    _GATE_JUDICIAL,
    _NICK_BASE_CLS,
    _NICK_GIVEN,
    _NICK_STOPWORDS,
    _NICK_SURNAME_CLS,
    _NICK_TITLE,
    _RESPONSIBLE_TITLE,
    _RESPONSIBLE_VALUE_DENY,
    PERSON_NOT_NAMES,
    RE_JUDICIAL_NAME_CTX,
    RE_NICKNAME,
    RE_NICK_PAREN,
    RE_OFFICER_NAME_CTX,
    RE_RESPONSIBLE_CTX,
    match_officer,
    match_person,
    person_not_name_reject,
)


# 人名：姓氏 + 1~3 个名字字（允许 · 与折叠空白）
_PERSON_CORE = (
    r"(?:[一-龥]{2}|[一-龥])"          # 复姓或单姓
    r"(?:" + G + r"[一-龥]){1,3}"
)
RE_PERSON = re.compile(_PERSON_CORE)


# ---------------------------------------------------------------- 规则结果


# J-0334 第二批：RuleHit/_clean 下沉 rules_base.py（各 rules_* 族模块共用；
# 此处导入即 re-export，门面 API 零变化）
from .rules_base import RuleHit, _clean  # noqa: E402


# ---------------------------------------------------------------- 主入口

# CJK 族必要字门控（第54轮性能优化）：与 @ / http 门控同构的单向安全门控——
# 正则必含的词在块内不存在 ⇒ 该正则必无匹配，直接跳过 finditer：
#   · RE_ORG 的实体必以 ORG_SUFFIXES 某后缀结尾
#   · RE_ADDRESS / RE_ADDRESS_A 分支A 必含区划词（省/市/区/…）、分支B 必含
#     门牌尾词（号/楼/室/…）——两者都在 ADDR_SUFFIX_RE 词集内
#   · RE_OFFICER_NAME_CTX 必含 POSITION_WORDS 某职务词
#   · RE_PLATE 第二字必为字母（has_alnum 门控）
# 真实案卷门控否定率（tests/perf_breakdown.py）：ORG 87%、ADDR 80%、职务 92%。
# 门控只做「否定跳过」，通过时行为与原正则完全一致（perf_diff 校验语义不变）。
_GATE_ORG_SUF = re.compile(_ORG_SUFFIX_RE + r"|[一-龥]{2}中心")
_GATE_ADDR_WORD = re.compile(ADDR_SUFFIX_RE)
_GATE_POSITION = re.compile("|".join(re.escape(w) for w in POSITION_WORDS))


def judicial_name_ranges(folded: str) -> List[Tuple[int, int]]:
    """司法监察称谓后的人名区间（r612，供引擎候选层抑制 PERSON 用）。

    只返回**人名本体**的 (start, end)，不含职务词；名字须过人名合理性
    守卫，与规则层 OFFICER_NAME 同口径，避免把「审判长宣布」这类叙述
    误当姓名。默认关时本函数照常调用——正是「不脱敏」得以成立的关键。
    """
    from .rules_person import is_plausible_person_name
    if not _GATE_JUDICIAL.search(folded):
        return []
    out: List[Tuple[int, int]] = []
    for m in RE_JUDICIAL_NAME_CTX.finditer(folded):
        seg = _clean(m.group(1))
        if not is_plausible_person_name(seg):
            continue
        # 懒惰首次命中的 2 字必合法时只取一个区间；否则按最长合法前缀
        # 扩展（如「欧阳明月」4 字名），用 (start, start+len) 覆盖所有形态。
        best = seg
        for extra in range(len(seg), 4):
            nxt = folded[m.start(1): m.start(1) + extra + 1]
            if is_plausible_person_name(_clean(nxt)):
                best = _clean(nxt)
            else:
                break
        out.append((m.start(1), m.start(1) + len(best)))
    return out




def match_rules(folded: str, cfg) -> List[RuleHit]:
    """
    在折叠文本上跑全部启用的规则，返回候选命中。

    score 越大优先级越高：
        1.00 带校验位通过的（身份证/统一社会信用代码/银行卡）
        0.95 上下文强命中（执法证号、执法人员姓名）
        0.80 结构化弱校验（手机、邮箱、车牌、案号）
        0.60 词典/形态（人名、机构、地址）
    """
    hits: List[RuleHit] = []

    def add(type_: str, m: re.Match, score: float, group: int = 0) -> None:
        text = m.group(group)
        s, e = m.span(group)
        if s < 0:
            return
        if not text:
            return
        hits.append(RuleHit(type_, s, e, text, score))

    enabled = cfg.enabled

    # --- 字符类门控（性能：真实案卷约 78% 段落是纯 CJK 散文，无数字无字母，
    #     但下方 15+ 条数字/字母依赖型正则仍会对每段做全量 finditer。
    #     门控为**单向安全**设计：门控否定 ⇒ 对应正则在该文本上必无匹配。
    #     · 必含数字的族（USCC 有 6 位区划码、CASE_NO 有 20xx 年份、
    #       DOC_NO 中段强制 \d、PASSPORT 有 8 位数字…）：has_digit
    #     · SOCIAL 账号可纯字母（zhang_wei）：has_alnum（⊇ has_digit）
    #     · EMAIL 必含 @ / URL 前缀只有 http(s):// 与 www.：C 层子串判定
    #     · ORG/ADDRESS/PERSON/OFFICER_NAME/PLATE 由 CJK 锚定，不做门控。
    #     perf_diff 会逐字节校验开关前后语义一致。
    has_digit = _GATE_DIGIT.search(folded) is not None
    has_alnum = has_digit or _GATE_ALNUM.search(folded) is not None
    # r113：中文数字电话唤醒（仅电话族，见上方门控注释）
    has_cn_run = _GATE_CN_RUN.search(folded) is not None
    # CJK 族必要字门控（r54）：上部门控正则的否定 ⇒ 对应正则必无匹配
    has_org_suf = _GATE_ORG_SUF.search(folded) is not None
    has_addr_word = _GATE_ADDR_WORD.search(folded) is not None
    # r006：法规固定搭配保护区间（ORG/ADDRESS 命中与其重叠即跳过）。
    legal_protected = prepare_ranges(
        [(m.start(), m.end()) for m in _LEGAL_PROTECT_RE.finditer(folded)])
    has_position = _GATE_POSITION.search(folded) is not None

    # --- J-0334 第二批拆分：证件/号码/联系/案号族 → rules_ids.py /
    #     rules_contact.py / rules_case.py（自包含、无闭包共享，
    #     digest 门禁锁 5801 段输出逐位不变）
    match_ids(folded, cfg, enabled, has_digit, add, hits)
    match_contact(folded, cfg, enabled, has_digit, has_cn_run, add, hits)
    match_id_ctx(folded, enabled, has_digit, has_alnum, add)
    match_case(folded, enabled, has_digit, has_alnum, add, hits)

    # --- 社交通信账号/编号族 ID_NO/内网主机名 HOST（r946）——J-0334 拆分
    #     至 rules_accounts.py（五族自包含、无闭包共享，digest 门禁锁等价）
    match_social_idno_host(folded, enabled, has_alnum, add)


    # --- J-0334 第三批拆分：机构/地址闭包三族 → rules_org.py /
    #     rules_addr.py（_emit_org 闭包随族整体下沉，digest 门禁锁
    #     5801 段输出逐位不变）
    match_org(folded, enabled, has_org_suf, legal_protected, hits)
    match_address(folded, enabled, has_addr_word, has_digit,
                  legal_protected, hits)

    # r966 审计 P1：财经词素守卫（ADDRESS 四分支统一出口）——「或负债
    # 在活跃市」类金融文本前缀滑行（「活跃市」当区划后缀）。真地址不含
    # 资产/负债/余额/人民币等财经词素，命中即拒（过度方向保守）。
    hits = [h for h in hits if not (h.type == "ADDRESS" and any(
        w in h.text for w in ("资产", "负债", "余额", "人民币")))]
    # r973 审计 P2（政府网站导航/部门名单实测）：RE_ORG lazy 跨行把
    # 名单逐条连吞成一个键（「新闻中心\n领导之窗\n…\n12345政民互动」
    # 「县委办\n县人大办\n…\n县发改局」），假名替换后整列导航全毁。
    # 特征：≥3 行、每行 ≤10 字、≥2 行以机构后缀结尾——名单的每行是
    # 完整机构条目（县农业农村局/县商务局）；财报表格窄列断行（「淮南
    # 矿业（集团）有限责任\n公司」「张家界\n华天酒\n店」）行数 ≤2 或
    # 含长行或后缀行 <2，不受影响；「XX有限公\n司」类断行不以「司」
    # 计后缀（「公司」被切断），保留原判。
    hits = [h for h in hits if not (
        h.type == "ORG" and _org_list_swallow(folded[h.start:h.end]))]
    # r973：ORG 候选首连字符（「-南漳县人民政府」——网站导航分隔符
    # 「-->」的「-」被 lazy 左滑吞进键头），假名后残留「-」破坏排版。
    # 首字符为连字符/箭头残片即裁到字母/汉字起（裁后不足 4 字放弃）。
    _cleaned_hits = []
    for h in hits:
        if h.type == "ORG" and h.text.startswith(("-", "—", "–", ">", "→")):
            _t = h.text.lstrip("-—–>→ ")
            if len(_t) >= 4:
                _off = len(h.text) - len(_t)
                h = RuleHit(h.type, h.start + _off, h.end, _t, h.score)
            else:
                continue
        _cleaned_hits.append(h)
    hits = _cleaned_hits
    # r973 审计 P1（执法案卷实测）：叙述虚词统一出口——「覆盖了主要
    # 驾培市场」的 lazy 左滑从「盖」起跳（「覆」被跳过），「市场」的
    # 「市」当区划后缀锚，_DIV_CHAIN_RE 分支产出「盖了主要驾培市」
    # 整段（该分支无逐分支虚词守卫，1115 分支的 _ADDR_PROSE_JUNK_RE
    # 检查覆盖不到）。统一出口与财经词素同构：真地址不含虚词；
    # 「和平路」类含虚词真地址不收虚词字的既有口径不变。
    hits = [h for h in hits if not (h.type == "ADDRESS"
                                    and _ADDR_PROSE_JUNK_RE.search(h.text))]

    # --- 人名/职务人名/司法监察人名 → rules_person_scan.py（J-0334
    #     第三批，digest 门禁锁等价；对 rules_role 函数级延迟导入）
    match_person(folded, cfg, enabled, hits)
    match_officer(folded, cfg, enabled, has_position, add)

    # --- 日期 / 金额 / 账号（默认关闭）——J-0334 第二批拆分至
    #     rules_optional.py（digest 门禁锁等价）
    match_dates_amounts(folded, cfg, enabled, has_digit, add)
    # --- 账号族 ACCOUNT/密码密钥族 SECRET（r949）——J-0334 拆分至
    #     rules_accounts.py（与 SOCIAL/ID_NO/HOST 同文件，digest 门禁锁等价）
    match_accounts_secrets(folded, enabled, has_digit, has_alnum, add)

    # --- 权属证书/经纬度/产品名/登记证号（默认关族）——J-0334 第二批
    #     拆分至 rules_optional.py（digest 门禁锁等价）
    match_optional(folded, enabled, has_digit, add, hits)

    # r965 审计 P1：证券简称（*ST张股类）——直接指向真实上市公司，同处
    # 代码/全称已换而简称残留仍可关联。独立块（*ST张股无数字，放证件族
    # has_digit 块内不触发）；按 ORG 收治（机构假名）。
    if "ORG" in enabled:
        for m in _RE_STOCK_ABBR.finditer(folded):
            add("ORG", m, 0.85, group=1)

    # r006：PERSON 机构词素边界守卫——「白沙银」「齐鲁银」「商银行」
    # 「司目前」「简称海」类低置信人名命中实际是机构名/普通词被从中
    # 切开（r005 审计 P2：误替成人名）。检查命中与相邻字构成的跨切
    # 窗口：头两字成词、前字+首字成词、尾字+后字成词，任一命中
    # 机构/公文词素即丢弃。仅用双字词素——单字职务尾缀（王伟院长/
    # 张三队长）是职务标题不是机构，一并拦截会把真人名连职务漏脱。
    if hits:
        hits = _filter_person_morpheme_cuts(folded, hits)

    # r695：CASE_NO 延展与 ORG span 重叠时钳制在 ORG 尾边界——
    # 「汉东港市生态环境局某县分局平郏环审（2022）1号」：左延展向左吞入
    # ORG「某县分局」，仲裁按重叠整段否决 CASE_NO、回退基 span「（2022）1
    # 号」，致「平郏环审」成孤儿残留（rj690-rj693 CASE_NO 残留主因）。
    # ORG 段在案号段之后收集，故后置钳制：span 起点钳到重叠 ORG 的尾边界
    # ——代字入脱敏区、ORG 完整保留、两者零重叠。
    if hits:
        for h in hits:
            if h.type == "CASE_NO":
                _org_ends = [o.end for o in hits
                             if o.type == "ORG" and h.start < o.end <= h.end]
                if _org_ends:
                    _ns = max(_org_ends)
                    if _ns > h.start:
                        h.start = _ns
                        h.text = folded[_ns:h.end]

    return hits


# r006：机构/公文双字词素——人名命中与相邻字跨切成这些词，说明切进
# 了词内部。词表取自 r005 审计实测案例与高频机构词素。
_PERSON_CUT_MORPHEMES = frozenset({
    "公司", "简称", "全称", "目前", "披露", "属于",
    "银行", "医院", "支行", "分行", "健委",
    "集团", "大学", "学院", "中心", "政府", "法院", "检察",
    "机关", "单位", "委员", "办公", "研究", "大队", "中队",
    "分局", "派出", "合作", "药业", "科技", "贸易", "实业",
    "执法", "市场", "监督", "管理", "有限", "股份", "证券",
    "保险", "学校",
    # r435（r009 审计 P2）：上市公司公告跨词片段 FP——「金净」（资金净额）
    # 「明如下」（说明如下）「余本金」（剩余本金）「全体成」（全体成员）
    # 「尚未明」（尚未明确）「应调整」（相应调整）「汽车高」（汽车高强度）
    # 等被判成人名（96-205 处/词）。词素相交即丢弃：净额/本金/如下/尚未/
    # 调整/全体/说明/资金/汽车/发行/募集/手续/鉴于/上述/实际/控股。
    "资金", "净额", "本金", "如下", "发行", "尚未", "调整", "全体",
    "说明", "汽车", "募集", "手续", "鉴于", "上述", "实际", "控股",
    # r021 审计 P0（F003）：「下落不明人林恭良」的「明人林」跨界误切
    # （「明」作姓起跳、人/林名尾）——「不明」词素与人名命中相交即丢弃；
    # 真名「下落不明」语境由 DATE/公告体例另行处理。
    "不明",
    # r020 审计 P1：「明李政」（证明李政华）、「包土地」（承包土地）——
    # 词素「证明」「承包」与人名命中区间相交即丢弃（「证明」尾字「明」
    # 被当姓起跳切出「明李政」、「承包」尾字「包」切出「包土地」）。
    # 两词均无人名重叠面（真名不含证明/承包二字组合）。
    "证明", "承包",
    # r020 neg_fuzz：姓表补「计」后「金额合计整数」切出「计整数」（6 处/
    # 600 轮）——「整数」词素相交即丢弃，真名不含整数字组合。
    "整数",
    # r457 审计轮：「标注了进口商中国农业生产资料集团公司」的 ORG 命中
    # 被前缀噪声拒绝后，「商中国」被人名路跨界命中（「进口商」尾字「商」
    # 作姓起跳）——「进口商」词素相交即丢弃。
    "进口商",
    # J1143（J-0401）：blind3 误伤实测——「等托管行」切出「管行」、「严禁
    # 外传」切出「严禁外」、「报文延迟」切出「文延迟」、「工程师上门」切
    # 出「师上」、「周转天数」切出「周转天」。词素相交即丢弃（真名不含
    # 这四个词素组合，与既有 r006 口径一致）。
    "托管", "严禁", "报文", "上门", "周转",
})

_PERSON_CUT_MORPH_RE = re.compile(
    "|".join(re.escape(x) for x in
             sorted(_PERSON_CUT_MORPHEMES, key=len, reverse=True)))


def _filter_person_morpheme_cuts(folded: str, hits: List[RuleHit]) -> List[RuleHit]:
    """过滤跨词素切出的 PERSON 命中（详见 match_rules 尾部注释）。

    重叠语义：命中与任一词素区间相交即丢弃——「商银行」与「银行」相交、
    「简称海」与「简称」相交，比仅查跨切窗口更能覆盖词素嵌在命中内部
    的情形（中国工商银行 → 商银行）。词素区间一次扫描共享。
    """
    ranges = prepare_ranges(
        [(m.start(), m.end()) for m in _PERSON_CUT_MORPH_RE.finditer(folded)])
    out: List[RuleHit] = []
    for h in hits:
        if h.type != "PERSON":
            out.append(h)
            continue
        if _overlaps_any(h.start, h.end, ranges):
            continue
        out.append(h)
    return out


# 含 · 的少数族裔/外族姓名（库尔班·买买提、阿卜杜拉·热合曼）边界字符集。
# 这类姓名不以汉字姓氏起头、且嵌在连续 CJK 文本里，纯正则易把相邻的职务词/动词
# 一起吞进来（"人阿卜杜拉·热合曼到场接"）。故改用「以 · 为中心向两侧延展 +
# 边界收缩」的扫描：
#   * 左缘粘连字：常作为职务/称谓词尾紧挨人名（"被询问人"->"人"、"当事人"->"人"），
#     要从姓名左缘剔除，否则 "人阿卜杜拉" 会被当成名字一部分；
#   * 右缘终止字：人名后紧跟这些字（动词/介词/称谓）即视为姓名结束，不再向右延展，
#     否则会吞掉 "到场接受" 之类紧跟的动词。
_DOT_NAME_LEFT_EDGE = frozenset("人员者的是称叫为系谓说名姓号与及和同被对向给")
_DOT_NAME_RIGHT_TERM = frozenset(
    "，。；：、？！“”‘’（）《》（）\n\r\t "
    "到在经由被已将于将经对从与及该本各某此其接受调查审理认为系为称叫"
    "的姓名当事人被询问被调嫌疑受害原告被告申请证人"
)


def _scan_dot_names(masked: str) -> List[Tuple[int, int, str]]:
    """
    含 · 的少数族裔/外族姓名扫描。

    以每个 · 为中心，向左右延展 CJK 段（最多各 6 字，遇占位符/非 CJK 即停），
    再左去粘连字、右遇终止字即止，最后用 is_plausible_person_name 闸门。
    返回 [(start, end, text), ...]。
    """
    out: List[Tuple[int, int, str]] = []
    covered: set = set()
    n = len(masked)
    i = 0
    while i < n:
        if masked[i] != NAME_DOT:
            i += 1
            continue
        if i in covered:
            i += 1
            continue
        # 左延展
        ls = i
        while (
            ls > 0
            and masked[ls - 1] != PLACEHOLDER
            and _is_cjk_char(masked[ls - 1])
            and (i - ls) < 6
        ):
            ls -= 1
        # 右延展（遇终止字即停，避免吞掉紧跟的动词）
        rs = i + 1
        while (
            rs < n
            and masked[rs] != PLACEHOLDER
            and _is_cjk_char(masked[rs])
            and (rs - (i + 1)) < 6
            and masked[rs] not in _DOT_NAME_RIGHT_TERM
        ):
            rs += 1
        # 左缘去粘连字
        while ls < i and masked[ls] in _DOT_NAME_LEFT_EDGE:
            ls += 1
        cand = masked[ls:rs]
        if NAME_DOT in cand and is_plausible_person_name(cand):
            out.append((ls, rs, cand))
            covered.update(range(ls, rs))
        i += 1
    return out


def _tail_gate(name: str) -> bool:
    """is_plausible_person_name 的尾字必要条件预筛（单向安全，不改变判定结果）：
    返回 False 时 is_plausible_person_name 必返 False。

    依据 is_plausible 内部分支：含 · 的少数民族姓名走专有结构判定、
    复姓（core[:2] 命中）直接放行——这两类不做尾字检查，故预筛一律放行；
    其余候选的尾字必须通过 GIVEN_TAIL / GIVEN_WORDS_2 任一守卫，
    否则 is_plausible 必在其最后的尾字分支拒绝。
    性能：_scan_persons 的多数候选（姓氏+任意字）在此挡掉，
    省去 is_plausible 内两趟大词表交替正则搜索（停用词 + PERSON_DENY）。
    r016：3 字候选（首字∈姓氏、中字∈GIVEN_TAIL）尾字不在白名单时放行
    ——is_plausible 已同步放行（over-mask 优于截半 under-mask，见该处
    注释），本预筛必须与之一致，否则 3 字候选在这里被挡、扫描器回退
    2 字截半（祝海润/姚春腾/侯俊屏 五案实测）。"""
    if NAME_DOT in name:
        return True
    core = name.replace(NAME_DOT, "")
    if not core:
        return True  # 交由 is_plausible 拒（其内部 if not core: return False）
    if core[:2] in COMPOUND_SURNAMES:
        return True
    # R970 审计：3 字候选名部（去姓）是高频词即拒——「章股东」（姓「章」
    # +名「股东」）把高频词当人名建键（「第四章 股东和股东会」→「第四
    # 陈 梅强和卫国华」）。只查静态纯叙述词表（_ORG_COMMON_WORD_BLOCK）
    # ——并集含「建国/卫生」类可作名部的 HF 词，误杀王建国/李卫生实测
    # （r955 注释同警示）。真人名去姓后是低频字组合（述权/洪波）不受影响。
    if len(core) == 3 and core[1:] in _ORG_COMMON_WORD_BLOCK_STATIC():
        return False
    if (len(core) == 3 and core[0] in SURNAMES and core[1] in GIVEN_TAIL):
        return True
    # r614 审计：官方隐名形态「姓+某」「姓+某某」预筛放行（与 is_plausible
    # r614 豁免分支保持一致——r016 教训：预筛与主判不一致会让扫描器回退
    # 截半）。交 is_plausible 同款分支判定，后续守卫全部保留。
    if core[-1] == "某" and core[0] in SURNAMES and len(core) in (2, 3):
        return True
    return core[-1] in GIVEN_TAIL or core in _GIVEN_WORDS_2_SET \
        or (len(core) >= 3 and core[1:] in _GIVEN_WORDS_2_SET)


_ORG_GUARD_PROXY_CACHE = None


def _ORG_COMMON_WORD_BLOCK_STATIC():
    """R970：_ORG_COMMON_WORD_BLOCK 的延迟代理（rules_patterns 反向依赖
    rules，直接 import 会循环；调用时才取，模块级缓存）。"""
    global _ORG_GUARD_PROXY_CACHE
    if _ORG_GUARD_PROXY_CACHE is None:
        from .rules_patterns import _ORG_COMMON_WORD_BLOCK
        _ORG_GUARD_PROXY_CACHE = _ORG_COMMON_WORD_BLOCK
    return _ORG_GUARD_PROXY_CACHE


# r480：尾段已迁至 rules_role.py（门面末尾 re-export 避循环导入）
from .rules_role import *  # noqa: E402,F401,F403

# r491：门面延迟解析兜底（PEP 562）。
# 历史门面风险：rules_role 反向 import rules 的 20 个符号；若调用方先
# import redact.rules_role，则本模块执行到末尾 `from .rules_role import *`
# 时对方尚未初始化完——门面里 _scan_persons 等符号静默缺失（实测）。
# 正常路径不受影响（属性已存在，不触发 __getattr__）；异常路径下按名
# 动态取，保证门面契约在任何导入顺序下都成立，零调用点改动。
def __getattr__(name: str):
    from . import rules_role as _role
    if hasattr(_role, name):
        return getattr(_role, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
