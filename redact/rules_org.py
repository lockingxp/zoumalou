# -*- coding: utf-8 -*-
"""机构识别族（J-0334 第三批，自 rules.py::match_rules 拆出）。

match_org：RE_ORG 主循环（跨行视图 J965/J1082、股份全称补召 J848、
简称括注 J955、跨行补召 r632、中心类第二循环 r470）+ J986 行业词锚，
以及 _emit_org 命中后处理闭包（部委守卫/案号尾字/房间噪声/前缀噪声/
键卫生/括号配对/司法停用词/公开机构白名单/法规保护区间）。

_emit_org 原为 match_rules 内闭包，捕获 folded/legal_protected/
enabled/hits 四个环境变量；下沉为 match_org 内嵌闭包后由签名显式
注入，闭包体逐字保留。行为逐位等价由 digest 门禁锁定
（工程工具链/_digest_match_rules.py，5801 段）。
"""
from __future__ import annotations

from functools import lru_cache
from . import rx as re  # J995：正则超时防护代理（与门面同源）
from typing import List
from .public_figures import is_public_org
from .rules_base import (
    RuleHit,
    _clean,
    _overlaps_any,
)
from .rules_postprocess import (
    _ORG_DOCWORD_RE,
    _SEP_CHARS,
    _addr_tail_of_prefix,
    _apply_post,
    _org_key_hygiene_bad,
    _org_strip_hygiene_noise,
    _post_org,
)
from .rules_patterns import (
    RE_ORG,
    RE_ORG_ABBR,
    RE_ORG_EN_ALIAS,
    _RE_LAW_FIRM_ABBR,
    _LAW_FIRM_X_BLOCK,
    _LAW_FIRM_FULL_BLOCK,
    _RE_ORG_LEAD_ANCHOR,
    ORG_SUFFIXES as _ORG_SUFFIX_SET_ALL,
    RE_ORG_CENTER,
    RE_ORG_INDUSTRY,
    RE_ORG_LTD_FULL,
    _ENTITY_PREFIX_NOISE_RE,
    _ORG_ROOM_NOISE_RE,
    _org_strip_prefix_noise,
    _org_strip_room_noise,
    _org_guard_words,
    _ORG_COMMON_WORD_BLOCK,
)
from .dictionary import (
    JUDICIAL_STOPWORDS,
    ORG_INDUSTRY_BRAND_CHARS,
    ORG_INDUSTRY_PREFIX_BLOCK,
)

# J1243（J-0446）：括注简称角色标签补充停用词（_org_guard_words 已含
# 当事人/申请人/原告/被告/第三人/代理人等核心法律角色，此处补齐其余）。
_ORG_ABBR_ROLE_EXTRA = frozenset((
    "委托人", "法定代表人", "负责人", "证人", "鉴定人", "辩护人", "公诉人",
    "上诉人", "被上诉人", "申请执行人", "被执行人", "再审申请人", "异议人",
    "债权人", "债务人", "保证人", "抵押人", "质权人", "出质人", "买受人",
    "出卖人", "承租人", "出租人", "借款人", "贷款人", "收货人", "发货人",
    "投保人", "被保险人", "受益人", "当事人名称", "相关方", "各方",
))

# J1275（J-0454）：ORG 属格机构——圣名缩写 + 属格「St. Brigid's」。
# folded 删空格后撇号保留；右界不可用字母断言——「Brigid's):」属格后
# 紧跟任意字符，'s 自身即强结构界。裸称属格路（Hengtai's）因无法
# 区分人名属格（Weiming's/Gao's）被误伤否决，留待机构裸称强锚。
_RE_GEN_ABBR_ORG = re.compile(
    r"(?<![A-Za-z])((?:St|Dr|Mr|Ms|Mrs|Sr|Jr|Fr)\.\s?[A-Z][A-Za-z]{2,20})'s"
)


@lru_cache(maxsize=1)
def _org_abbr_guard() -> frozenset:
    """括注简称守卫=_org_guard_words()∪角色补充表，进程级缓存零重建。"""
    return _org_guard_words() | _ORG_ABBR_ROLE_EXTRA

# J1251（J-0448）：ex-前缀英文机构简称——「(ex-Orbitek)」；folded 保留连字符
_RE_EX_ORG = re.compile(
    r"(?<![A-Za-z])ex-([A-Z][A-Za-z0-9&.]{2,20})(?![A-Za-z0-9])"
)


# ---------------------------------------------------------------- J962：部委名后缀守卫
# J962（J-0346，噪声 rj961 实证）：完整部委名不作 lazy 左伸锚。
# 「水利部」等国家层级机构名是完整称谓而非后缀——无地域前缀参数
# （省级同类机构用 厅/局 后缀，如「XX省水利厅」），RE_ORG 的 lazy
# 左伸把它们当后缀锚时必然把前文卷进当字号（rj961 实证：表格
# 「品目值⏎采购单位⏎水利部水土保持监测中心」跨行补召把
# 「水文仪器设备采购单位水利部」注册成 ORG，压过真名「水利部水土
# 保持监测中心」的 CENTER 命中致整段残留）。凡匹配以完整部委名
# 结尾且左伸非空即弃：独立部委名本就无「前缀+部委」真实形态，
# 零召回损失；部委下属机构由自身尾缀（中心/委员会/分局/厅）正常
# 接管，不受影响。
_ORG_MINISTRY_NAMES = frozenset({
    "水利部", "财政部", "教育部", "司法部", "商务部", "民政部",
    "国家安全部", "工业和信息化部", "科学技术部", "人力资源社会保障部",
    "自然资源部", "住房城乡建设部", "交通运输部", "应急管理部",
    "农业农村部", "审计署", "国家发展和改革委员会",
    "全国人民代表大会常务委员会", "中国人民政治协商会议全国委员会",
})


def _org_trim_tail_start(folded: str, s: int, e: int, tail_len: int) -> int:
    """J965（J-0347）：trim 后尾段在 folded 区间内的起点（分隔符感知）。

    r632 跨行命中的 span 含换行，而 name 长度不含换行——原
    `s = e - len(name)` 会把起点右移 N 个换行位，name 与 span 文本错位
    （注册键变成移位伪串「法申请人民法院」）。从右往左数第 tail_len 个
    非分隔符字符即正确起点；仅收窄、不扩大。
    """
    seen = 0
    i = e - 1
    while i >= s:
        if folded[i] not in _SEP_CHARS:
            seen += 1
            if seen == tail_len:
                return i
        i -= 1
    return s


_ORG_LIST_SUFFIXES = (
    "局", "办", "委", "部", "心", "社", "馆", "校", "会", "联", "科",
    "台", "站", "队", "所", "处", "中心", "办公室",
)


def _org_list_swallow(raw_span: str) -> bool:
    """r973：导航/部门名单连吞判定（详见使用点注释）。

    判定基于 **folded 原文区间**（hit.text 是去换行形态，split("\n")
    永远 1 行——名单连吞在 folded 上匹配时换行被当普通字符吞进，
    但原文区间保留换行）。≥4 行全短且 ≥2 行以机构后缀结尾即名单
    （每行一个完整条目，条目自带后缀）；3 行同规——排除财报窄列断行
    （「山东省国际信/托股份有限公/司」后缀 0、「张家界/华天酒/店」
    后缀 1、「XX有限公/司」2 行不触发）。
    379 合并修订（J1082×r973 冲突）：原 ≥4 行分支「全短即名单」
    不查后缀，误杀竖排断行的单个机构名（「醴陵市/市场/监督管理
    局/行/政/处罚决定书」7 短行 suf=1，是真机构名被 PDF 硬换行拆
    行，非名单）——J1082 行首锚定补召依赖该形态召回。名单的每行
    是独立完整机构（县委办/县人大办/县发改局），后缀行 ≥2 恒成立，
    收紧后实证名单场景不受影响。
    """
    lines = raw_span.split("\n")
    if len(lines) < 3 or any(len(ln) > 10 for ln in lines):
        return False
    suf = sum(1 for ln in lines if ln.endswith(_ORG_LIST_SUFFIXES))
    return suf >= 2


_ORG_SUFFIX_TUPLE = tuple(sorted(_ORG_SUFFIX_SET_ALL, key=len, reverse=True))


def match_org(folded: str, enabled, has_org_suf: bool, legal_protected,
              hits: List[RuleHit]) -> None:
    """机构族（原 match_rules _emit_org 闭包 + 机构段 + 行业词锚）。"""
    def _emit_org(m):
        res = _apply_post(m.group(0), m, _post_org, 4)
        if res is None:
            return
        s, e, name = res
        # J962（J-0346）：完整部委名左伸弃用（见 _ORG_MINISTRY_NAMES 注）——
        # 「水文仪器设备采购单位水利部」类伪命中在此拦截，真名由
        # CENTER 路正常接管（不再被重叠抑制）。
        for _mn in _ORG_MINISTRY_NAMES:
            if name.endswith(_mn) and len(name) > len(_mn):
                return
        # r696（大功能·CASE_NO 全形态残留根治）：案号尾字「号」不卷入机构名——
        # 「（南环马罚告字〔2025〕2号江城半岛合作社」形态中 ORG 正则左端吞案号
        # 尾字「号」成「号江城半岛合作社」，与案号 span 重叠仲裁致案号整体漏脱
        # （rj696-rj717 CASE_NO 全形态残留主因）。命中以「号」起且前文是案号尾
        # （年份括号+代字+序号+号）→ 收窄起点跳过「号」，案号 span 得以存活。
        if name.startswith("号") and s > 0 and folded[s - 1].isdigit():
            _tail = folded[max(0, s - 25):s]
            if re.search(
                    r"(?:[（(\[〔]\s*20\d{2}\s*[）)\]〕]|第\s*20\d{2}\s*年)"
                    r"[\u4e00-\u9fa5A-Za-z0-9\x00\-‐-―_]{0,20}?_?\d{1,6}$",
                    _tail):
                s += 1
                name = name[1:]
        # r435（r009 审计 P2）：门牌/楼层噪声——lazy 左端匹配会把噪声段
        # 连同公司后缀整段卷进；切到最后噪声片之后 salvage，失败才拒绝。
        # 注意局部变量不可叫 _clean（与模块级 _clean() 清洗函数撞名，
        # 会让整个 match_rules 里对它的既有调用变 UnboundLocal）。
        if _ORG_ROOM_NOISE_RE.search(name):
            _clean_org = _org_strip_room_noise(name)
            if _clean_org is None:
                return
            s = _org_trim_tail_start(folded, s, e, len(_clean_org))
            name = _clean_org
        # r020 审计 P1：边界吞字——lazy 左端把「执行人/申请执行人/
        # 民事判决确定的」等角色词前缀卷进机构名（「执行人刘震与被
        # 执行人合肥众投…」），错误键进映射表后 r015 子串召回把
        # 「执行人」单独替换成假名切片（「被青港海」类破坏）。
        # r468 审计 P1：不能整段拒绝——finditer 非重叠扫描会连内部
        # 干净机构名一起跳过（恒丰银行/悠果园公司明文泄漏实测），
        # 改为 salvage 收窄到干净尾段，收窄失败才拒绝。
        if _ENTITY_PREFIX_NOISE_RE.search(name):
            _clean_org = _org_strip_prefix_noise(name)
            if _clean_org is None:
                return
            s = _org_trim_tail_start(folded, s, e, len(_clean_org))
            name = _clean_org
        # r469 审计 P2：键卫生复核（详见 _ORG_CORE_TAIL_JUNK 注）——
        # r021 中心类后缀扩容后 prose 脏键（「车辆归他的管理中心」类）
        # 整段命中进映射表，剥后缀残余 core 含虚词/叙述动词即拒绝。
        # r470 审计 P1：不能整段拒绝——「与济宁市恒丰物流经营部」类
        # 含连接词/角色词前缀的命中拒绝即明文泄漏（v1.0.230 脏键但
        # 至少脱敏）；与 r468 prefix-noise salvage 同构，切到噪声词
        # 终点后的干净尾段，收窄失败才拒绝。
        if _org_key_hygiene_bad(name):
            _clean_org = _org_strip_hygiene_noise(name)
            if _clean_org is None:
                return
            s = _org_trim_tail_start(folded, s, e, len(_clean_org))
            name = _clean_org
        # r016：括号不成对的 ORG 命中拒绝——ORG 正则字符类含「（）()」，
        # 「笔录(于瑞莲」类左括号会被卷进机构名（右括号是边界），建立
        # 「笔录(友谊百货」类污染键后其 2-gram 继续扩散（实测
        # 「调查笔录」被召回成「调查汉江」）。文件名括注（人物注记/
        # 序号）是结构分隔符不是机构名成分；正常含括号机构名
        # 「XX公司（分公司）」成对保留。
        # J851 记档：噪声 851 case1「合同包1(2026年度XX部分）」形态
        # 残留——lazy 28 字长候选吞掉短键区域，r016 拒绝后短键一并
        # 漏召；但剥后键含嵌套括注不成对，salvage 三验未改变行为
        # （_post_org 对「2(2026年」起候选已有剥离能力），维持原语义
        # 待 J852 instrument 深挖（monkeypatch spy 逐守卫定位）。
        if name.count("(") != name.count(")") or name.count("（") != name.count("）"):
            return
        if name in JUDICIAL_STOPWORDS:
            return
        # r947（J-0332 借鉴项 8，Veil PUBLIC_ORGS）：公开机构白名单——
        # 法院/仲裁委/国有大行等公共机构名非个人信息不脱敏。
        if is_public_org(name):
            return
        # r947：业务单据词混入（「缺少费用明细清单和银行」类跨词
        # 命中，机构名不含清单/明细/流水等单据词素）。
        if _ORG_DOCWORD_RE.search(name):
            return
        # r006：法规固定搭配（县级以上人民政府等）不作为机构命中
        if legal_protected and _overlaps_any(s, e, legal_protected):
            return
        # r006：法院/政府类机构 0.64 压地址 0.63——救济句式
        # 「依法直接向昌黎县人民法院」会被地址通道左滑吞成
        # 「法直接向昌黎县人民法院」，法院/政府机构让 ORG 胜出后
        # 地址命中因重叠被弃，句式骨架「依法直接向」得以保留。
        score = 0.64 if name.endswith(("人民法院", "人民政府")) else 0.62
        hits.append(RuleHit("ORG", s, e, name, score))
        # r007：机构命中被 _split_org_address 剥掉的地理前缀（「蓬莱市
        # 大辛店镇康荀农资经销处」剥出「康荀农资经销处」后前缀落地）
        # 不再两头发空——前缀含区划时补一条 ADDRESS 命中，走同一映射
        # 键（独立出现的镇名同键同假值），消除「半换半留」。
        if s > m.start() and "ADDRESS" in enabled:
            atail = _addr_tail_of_prefix(folded[m.start():s])
            if atail:
                hits.append(RuleHit("ADDRESS", s - len(atail), s,
                                    atail, 0.63))

    # --- 机构（实体必含机构后缀，无后缀词的块直接跳过 finditer）
    if has_org_suf and "ORG" in enabled:
        # r470：主循环原始匹配区间——中心循环的重叠判据（主循环 salvage
        # 会收窄 name 区间，「购物艺术中心L6层…公司」salvage 后只剩尾部，
        # 与中心短命中不重叠；但原始匹配含地标，中心命中必须让位）。
        _org_raw_spans = []


        # J965（J-0347）：跨行孤 fragment 守卫——视图前置构建。去换行视图
        # 上 RE_ORG 的跨行匹配（原文区间含换行）按 folded 结束位置建索引；
        # 主路径行首命中若与某跨行匹配同终点，即它是跨行整串的后缀碎片
        # （「并依⏎法申请人民法院」的行首「法申请人民法院」）。让位条件
        # 收窄：仅当整串 _post_org 即拒绝（救济句式/裸泛称/计数短语家族
        # ——整串不是机构，碎片必为伪键）才让位；整串被 docword/部委/
        # 公开机构等内容守卫拒绝时行首碎片可能是合法机构尾段（「费用
        # 明细清单和⏎银行股份有限公司」），保持主路径独立注册（旧行为）。
        # 整串合法则由 r632 注册整串（机构名跨行断开的真名）。
        _org_xl_ends = set()
        _org_xl_pairs = []
        if "\n" in folded:
            _org_chars, _org_pos = [], []
            _org_ls = set()          # J1082：视图中的行首下标集
            _pending_ls = True       # 文首/换行后首个字符是行首
            for _i, _ch in enumerate(folded):
                if _ch in "\r\n":
                    _pending_ls = True
                    continue
                if _pending_ls:
                    _org_ls.add(len(_org_chars))
                    _pending_ls = False
                _org_chars.append(_ch)
                _org_pos.append(_i)
            _org_norm = "".join(_org_chars)
            for _m in RE_ORG.finditer(_org_norm):
                _s0, _e0 = _m.span()
                _s, _e = _org_pos[_s0], _org_pos[_e0 - 1] + 1
                if "\n" not in folded[_s:_e]:
                    continue
                _org_xl_pairs.append((_s, _e))
                if _post_org(_clean(folded[_s:_e])) is None:
                    _org_xl_ends.add(_e)
            # J1082（J-0385）：行首锚定补召——全局 finditer 的贪婪匹配
            # 会被上一行行尾粘接污染（「…html⏎醴陵市…」视图拼成
            # 「html醴陵市市场监督管理局」，与 URL 命中重叠被弃，内部
            # 短匹配因 finditer 非重叠永无机会——J1082 噪声轮 batch-02
            # 实证）。行首起步的 match 无头部污染，作为第二采集面补充；
            # 与 finditer 命中重复的 (s,e) 去重。
            for _ls in sorted(_org_ls):
                _m2 = RE_ORG.match(_org_norm, _ls)
                if not _m2:
                    continue
                _s0, _e0 = _m2.span()
                _s, _e = _org_pos[_s0], _org_pos[_e0 - 1] + 1
                if "\n" not in folded[_s:_e]:
                    continue
                if (_s, _e) in _org_xl_pairs:
                    continue
                _org_xl_pairs.append((_s, _e))
                if _post_org(_clean(folded[_s:_e])) is None:
                    _org_xl_ends.add(_e)

        for m in RE_ORG.finditer(folded):
            # J965（J-0347）：行首孤 fragment 让位（见上方视图注释）
            if _org_xl_ends and m.start() > 0 \
                    and folded[m.start() - 1] == "\n" and m.end() in _org_xl_ends:
                continue
            _org_raw_spans.append(m.span())
            _emit_org(m)
        # J848（J-0289）：股份类机构全称补召——r632 同范式（第二循环）。
        # RE_ORG lazy 左端在「中国银行」处最短完成（「银行」是后缀锚），
        # 中段「股份有限公司」整串==后缀被 r008 丢弃、尾段「福州市分行」
        # 独立成键——全称被切 3 段，中段 6 字系统性漏召（J827 T1/T3 双证）。
        # 全称长键直接登记（不查重叠——与既有短命中同类型包含），由仲裁层
        # r412 长者胜出自动收敛为单键。
        for m in RE_ORG_LTD_FULL.finditer(folded):
            _emit_org(m)
        # J955：简称括注（（下称恒泰））——简称裸名按 ORG 高分登记；
        # 与既有 ORG 命中重叠时让位（全称已覆盖时简称区间已在内）。
        # J1243（J-0446）：角色标签守卫——「（以下简称当事人）」等法律角色词
        # 不是机构简称，误建 ORG 键会污染跨文档共享映射表致产物残留审计失败；
        # _org_guard_words() 带缓存，逐文档零重建开销。
        _abbr_guard = _org_abbr_guard()
        for m in RE_ORG_ABBR.finditer(folded):
            _s, _e = m.start(1), m.end(1)
            _abbr = m.group(1)
            if _abbr in _abbr_guard:
                continue
            if any(h.start < _e and h.end > _s for h in hits):
                continue
            hits.append(RuleHit("ORG", _s, _e, _abbr, 0.75))
        # J955 记档：表格键值路（公司 华腾）已删——blind3 实测 +8 误伤
        # 只换 -2 泄漏（键+SEP+值的裸值与表格上下文动词/碎片同形，
        # 「公司 发布」类误抓），收益误伤比不成立；中文裸简称留 J-0339
        # 别名归一路（「下称 X」括注路保留，那是强 cue）。
        # J955：英文机构名走 engine 层 raw 通道（fold_text 删拉丁空格破坏
        # 词界，r732 同款结论）——见 engine.py _RE_ORG_EN 循环。
        # r632（网络语料跨行机构名补召）：md 文书排版换行把机构名
        # 打断（「中国证券监督管\n理委员会」），RE_ORG 字符类不含换行
        # 整串不命中，产物原文保留、审计折叠后拼回成键报真残留。
        # 与 r623 案号同范式：仅在 folded 含换行时构造去换行视图补召，
        # 只登记「原文区间含换行」的新候选；替身 match 的 group(0) 用
        # folded 原文区间（_apply_post 的 _SEP_CHARS 含 \n，坐标一致）。
        # J965（J-0347）：视图构建已前置到主循环之前（孤 fragment 守卫
        # 复用同一份），此处只消费 _org_xl_pairs。
        if _org_xl_pairs:
            class _NormSpan:
                def __init__(self, text, s, e):
                    self._t, self._s, self._e = text, s, e

                def group(self, _n=0):
                    return self._t

                def start(self, _n=0):
                    return self._s

                def end(self, _n=0):
                    return self._e

            for _s, _e in _org_xl_pairs:
                if any(h.start < _e and h.end > _s for h in hits):
                    continue  # 与既有候选重叠，不重复登记
                _emit_org(_NormSpan(folded[_s:_e], _s, _e))
        # r470：中心类通用分支第二循环——只填主循环（枚举后缀）没有
        # 覆盖的缝隙。与主循环**原始匹配**或既有 ORG/ADDRESS 命中重叠的
        # 中心短命中一律让位（「购物艺术中心L6层…公司」类地标场景
        # 主循环已卷到公司后缀，中心短命中若采纳会把地标名独立
        # 假名化，r009 契约破坏）。
        for m in RE_ORG_CENTER.finditer(folded):
            if any(not (m.end() <= rs or m.start() >= re_)
                   for rs, re_ in _org_raw_spans):
                continue
            if _overlaps_any(m.start(), m.end(),
                             [(h.start, h.end) for h in hits
                              if h.type in ("ORG", "ADDRESS")]):
                continue
            _emit_org(m)


    # J986（J-0342）：行业词锚——「字号(2)+行业词(2)」4 字无后缀短
    # 机构名（前雇主/表格压平/行内叙述形态：云帆网络/星河科技/宏拓
    # 机械/律泰科技，blind3 ORG 泄漏 34 中 11 条此家族）。守卫：字号
    # 首字须为品牌字（拒「算机网络」类词中碎片）+字号黑名单（拒
    # 发展科技/现代物流类短语）+与既有 ORG 命中重叠让位（有后缀全
    # 名由主循环接管）。J955 教训在案：验收线 evalAB 误伤 ≤+3、
    # 噪声 ≥96%，不过即收紧或撤。
    for m in RE_ORG_INDUSTRY.finditer(folded):
        if "ORG" not in enabled \
                or m.group(1) in ORG_INDUSTRY_PREFIX_BLOCK \
                or m.group(1)[0] not in ORG_INDUSTRY_BRAND_CHARS:
            continue
        _s, _e = m.start(), m.end()
        if any(h.start < _e and h.end > _s for h in hits):
            continue
        _emit_org(m)

    # J1129（J-0398）：X所律所简称（铭德所/鸿德所）——左界+词素+黑名单
    # 三重守卫见 rules_patterns._RE_LAW_FIRM_ABBR 注；评分 0.72（形态
    # 强，校准后 0.78 自动区）。
    if "ORG" in enabled:
        _guard_words = _org_guard_words()
        from .rules import _HF_DICT_WORDS, _common_words_active
        _cw = _common_words_active()
        for m in _RE_LAW_FIRM_ABBR.finditer(folded):
            _seg = m.group()
            # 通用机构所整词 containment（阳看守所 ⊃ 看守所）整段拒绝
            if any(_w in _seg for _w in _LAW_FIRM_FULL_BLOCK):
                continue
            # 只认 2 字 X：3 字段直取；4 字段须首字为虚词（贪婪吞了
            # 「我是铭德所」的「是」）才去首字——非虚词头的 4 字段
            # （工作日所/阳看守所/蓬莱区所/王飞飞所）整段是跨词碎片，
            # 去首字只会产出「作日所」类新垃圾，整段拒绝。
            if len(_seg) == 4:
                if _seg[0] not in "的了在是和与及为将把被向对从以按据由于至或并报":
                    continue
                _x, _xs = _seg[1:3], m.start() + 1
            else:
                _x, _xs = _seg[:2], m.start()
            # 段前边界（trimming 后的实际起点）：前邻非 CJK 或虚词字
            # 才可起段——「经营场所」的「经」、「注释所」的「识」是跨词
            # 粘接由此拒绝；「我是铭德所」trimming 后前邻「是」是虚词
            # 放行。
            if _xs > 0:
                _prev = folded[_xs - 1]
                # 前邻须非汉字（标点/SEP/拉丁/数字是边界；汉字区间判定
                # 使中文句号「。」不误判为 CJK 粘接）或为虚词字
                if (_prev != "\x00" and "一" <= _prev <= "鿿"
                        and _prev not in "的了在是和与及为将把被向对从以按据经由于至或并"):
                    continue
            if _x[0] in "的了在是和与及为将把被向对从以按据经由于至或并":
                continue
            if "师" in _x or "务" in _x:
                continue
            _full = _x + "所"
            if (_full in _guard_words or _x in _LAW_FIRM_X_BLOCK
                    or _x in _ORG_COMMON_WORD_BLOCK or _x in _HF_DICT_WORDS
                    or _x in _cw):
                continue
            _s, _e = _xs, _xs + len(_full)
            if any(h.start < _e and h.end > _s for h in hits):
                continue
            hits.append(RuleHit("ORG", _s, _e, _full, 0.72))

    # J1129（J-0398）：英文全称括号别名（Ltd. (Yuanhe)）——与既有
    # ORG/ADDRESS 命中重叠让位（全称已检出时括注在全名内不重复登记）。
    if "ORG" in enabled:
        for m in RE_ORG_EN_ALIAS.finditer(folded):
            _s, _e = m.start(1), m.end(1)
            if any(h.start < _e and h.end > _s for h in hits):
                continue
            hits.append(RuleHit("ORG", _s, _e, m.group(1), 0.75))

    # J1129（J-0398）：前导词锚点（公司 华腾）——J986 验收线把关联
    # （blind3 误伤 ≤+3，不过即撤）。评分 0.55：低于 PERSON（0.58/0.60）
    # 与主路 ORG（0.62），重叠仲裁必让人名/真机构胜出。
    if "ORG" in enabled:
        for m in _RE_ORG_LEAD_ANCHOR.finditer(folded):
            _name = m.group(1)
            if _name in _ORG_COMMON_WORD_BLOCK or _name in _guard_words:
                continue
            if _name[0] in "的了在是和与及为将把被向对从以按据经由于至或并":
                continue
            if _name.endswith(_ORG_SUFFIX_TUPLE):
                continue
            _s, _e = m.start(1), m.end(1)
            if any(h.start < _e and h.end > _s for h in hits):
                continue
            hits.append(RuleHit("ORG", _s, _e, _name, 0.55))

    # J1251（J-0448）：ex-前缀英文机构简称——「Michael Zhou (ex-Orbitek)」。
    # 纯英文文档无中文机构后缀，须置于 has_org_suf 总门控外（同 J1209 口径）；
    # 角色/守卫表与既有命中重叠双重让位，防误抓角色词或已有全称。
    if "ORG" in enabled:
        _ex_guard = _org_abbr_guard()
        for m in _RE_EX_ORG.finditer(folded):
            _s, _e = m.start(1), m.end(1)
            _brand = m.group(1)
            if _brand in _ex_guard or _brand.lower() in _ex_guard:
                continue
            if any(h.start < _e and h.end > _s for h in hits):
                continue
            hits.append(RuleHit("ORG", _s, _e, _brand, 0.72))

    # J1275（J-0454）：ORG 属格机构——圣名缩写 + 属格（「St. Brigid's」）。
    # 缩写点 + 属格为强结构，天然区分人名属格；与既有 ORG/ADDRESS
    # 命中重叠让位（同 RE_ORG_ABBR 口径）。裸称属格路因人名误伤否决。
    if "ORG" in enabled:
        for m in _RE_GEN_ABBR_ORG.finditer(folded):
            _s, _e = m.start(1), m.end(1)
            _name = m.group(1)
            if any(h.start < _e and h.end > _s for h in hits):
                continue
            hits.append(RuleHit("ORG", _s, _e, _name, 0.75))
