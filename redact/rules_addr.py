# -*- coding: utf-8 -*-
"""地址识别族（J-0334 第三批，自 rules.py::match_rules 拆出）。

match_address：RE_ADDRESS/RE_ADDRESS_A 主循环 + r452 私密层级
扩展（小区/POI、独立楼栋、裸村名、区划链、单级区划）。
拆分依据与等价性口径同 rules_org。
"""
from __future__ import annotations

from . import rx as re  # J995：正则超时防护代理（与门面同源）
from typing import List
from .public_figures import is_public_org
from .rules_base import (
    RuleHit,
    _overlaps_any,
)
from .rules_person import (
    _ADDR_PRONOUN_RE,
    _ADDR_PROSE_JUNK_RE,
)
from .rules_postprocess import (
    _ADDR_ORG_TAIL_RE,
    _apply_post,
    _post_addr,
)
from .rules_patterns import (
    RE_ADDRESS,
    RE_ADDRESS_A,
    _ENTITY_PREFIX_NOISE_RE,
    _org_strip_prefix_noise,
)
from .dictionary import JUDICIAL_STOPWORDS


# ---------------------------------------------------------------- r452：地址私密层级
# 依据 r452 搜索轮（funstory-ai/aifw 11 层级地址模型：隐私阈值=L5 门牌号起，
# 小区/楼栋/楼层/房号须脱敏）+ r015/r016 审计证据（小区名/楼栋/镇村名残留，
# r009 P2 遗留）。三型全部要求地址锚或强后缀，弱后缀（花园/广场/中心/大厦）
# 的日常语义太常见（购物中心/花园餐厅/市民广场），无锚必误伤。
_ADDR_PRIVACY_STRONG = frozenset({
    "小区", "苑", "山庄", "别墅", "庄园", "园区", "庭院", "家园",
})
# 小区/POI 型（+可选楼栋尾）与独立楼栋型（前置数字，aifw 守卫）
_ADDR_PRIVACY_RE = re.compile(
    r"([一-龥A-Za-z0-9]{2,10})"
    r"(小区|花园|广场|苑|大厦|公寓|庄园|园区|写字楼|商城|山庄|别墅|庭院|家园"
    r"|府|馆|塔|阁|岛|居|庄村|城|庄)"
    # r466 修复（John 审计）：楼栋尾只收**数字**楼号——原可选组混入汉字
    # 数词 [一二三四五六七八九十]{1,3}，与下方注释「汉字数词是无限指
    # 泛指、不是可定位门牌」自相矛盾（实测「幸福家园一栋」整段命中）。
    # 泛指语义由既有 `[这那每一两半某]栋楼?$` 守卫兜底。
    r"(?:(?:\d{1,3})(?:号楼|号院|栋|幢|座|单元|室))?"
    # r452 审计 P2：独立楼栋型只收**数字**楼号（「3号楼/11栋」）——
    # 汉字数词（「一栋/两座」）是无限指泛指（「一栋楼着火了」），
    # 不是可定位门牌；前置泛指守卫（这/那/每一…）因此成为死代码，删除。
    r"|(?:\d{1,3})(?:号楼|号院|栋|幢|座)"
)
# 裸村名：1~4 字 + 村（r015 审计：果*/张*/乐*/姜*/白* 类村名残留）
_VILLAGE_RE = re.compile(r"[一-龥]{1,4}村")
# r022 审计 P1：单级区划——2-3 字专名 + 区/县。左边界禁汉字/字母数字
# （「XX区」前是动词/标点才起）；右边界放开（模板句「蓬莱区所有」
# 后跟汉字）。泛称（辖区/景区/园区/社区/城区/厂区/校区…）由前一字
# 挡词表拦截；「市」单级不做（本市/城市/都市 类泛称面太大）。
_DIV_SINGLE_RE = re.compile(r"(?<![一-龥A-Za-z0-9])[一-龥]{2,3}[区县]")
_DIV_SINGLE_BLOCK = frozenset(
    "辖景园社城郊山矿林牧市县分战赛考商住验试开保风度业民产活公化育生"
    "疗事戒航护管制冲渡缘中集华水火震灾安特经技军警库学医诊禁防盐渔垦"
    "边海路桥街巷村屯寨组队户室号栋幢层间房铺厂店站场校部处所里外前后"
    "左右上下东北南西北工老新旧发示济开"
    # r022：代词/范围字——「本市各区/全县/该区/我区」类指示组合不是专名
    "我该本你他她其此这那每某全各")
# 通用村名/泛称（「农村」「村庄」类不是具体村名）
_VILLAGE_COMMON = frozenset({
    "农村", "村庄", "乡村", "村落", "村口", "村里", "村东", "村西", "村南",
    "村北", "村民", "村镇", "村委", "村委会", "村部", "村小", "山村", "渔村",
    "新农村", "村容", "村貌", "全村", "各村", "本村", "该村", "进村", "上岗村",
    # r452 审计 P2：动词/代词+村（「张某回村」「到咱村」）不是具体村名
    "回村", "我村", "某村", "俺村", "咱村", "到村", "离村", "驻村", "去村",
    "过村", "沿村",
    # r466 修复（John 审计）：人称代词+村（「我们村/他们村/你们村」）——
    # 「们」不在原 [-2:] 表中（「们村」未收录），实测整段命中当村名。
    # 同族一并补。
    "我们村", "你们村", "他们村", "咱们村", "人家村", "自己村",
    "俺们村", "咱这村", "那个村", "这个村", "哪个村", "全村人",
})
# r452 审计 P1：group1 自锚定必须形态完整——「我县/该市/全市/我市」类
# 「代词+区划」与「回村/张家」类动词/地名碎片不是行政区划，泛搜会把
# 「我县城」「张某回村后并未在家居」整段误锚成地址。仅接受 ≥2 汉字+
# 区划尾（「莱阳市/北京市/朝阳区」）；不含「村」——村名锚由裸村名
# 分支自管（_addr_anchor_near 前窗）。
_GROUP1_DIV_RE = re.compile(r"[一-龥]{2,6}(?:省|市|县|区|镇|乡|旗|盟|街道)")


# r017 审计 F003：纯区划链（「曲靖市麒麟区」「仙游县榜头镇」）——
# 分支A 强制门牌尾（ADDR_SUFFIX_RE），纯区划链完全不覆盖；采购公告/
# 导航栏的区镇名整段残留（源∩产物）。两级链（市+区/县+镇）是完整
# 行政区划形态，免锚；单级（「榜头镇」）须锚防「城区/辖区」泛称。
# r470 审计 P1：第一级 [一-龥]{2,6} 原本不排村级字——「大柳行村烟台市
# 蓬莱区大辛店镇」被连吞成一级「大柳行村烟台市」（村当区划字）+
# 二级「蓬莱区大辛店镇」，「村」进地址键（裸村名型 _VILLAGE_RE 本应
# 单独收治「大柳行村」）。第一级排除村/组/队/寨/屯——「XX村」由
# 裸村名型负责，区划链从高级头（市/区/县）起算。
_DIV_CHAIN_RE = re.compile(
    r"(?:(?![村组队寨屯])[一-龥]){2,6}(?:省|市|县|区|镇|乡|街道)"
    r"(?:[一-龥]{2,6}(?:省|市|县|区|镇|乡|街道|社区))?"
)
# 代词首字（「我县城区」「该市郊区」类泛指不是具体地址）；「本溪市」
# 类真地名第二字非区划字，不受影响。
_DIV_PRONOUN_RE = re.compile(r"[我该本你他她其此这那每某全各][省市县区镇乡村]")


def _addr_anchor_near(folded: str, pos: int) -> bool:
    """r452：pos 前 30 字窗口内是否有地址锚（区划词/道路/引导词）。

    弱后缀（花园/广场/中心/大厦/城/馆/塔/阁/岛/居/庄/府）必须有锚才报，
    防「购物中心」「花园餐厅」「城会玩」类日常语义误伤。"""
    lo = max(0, pos - 30)
    window = folded[lo:pos]
    if not window:
        return False
    if _ADDR_ANCHOR_RE.search(window):
        return True
    return False


_ADDR_ANCHOR_RE = re.compile(
    r"(?:省|自治区|市|区|县|旗|镇|乡|街道|村|社区|屯|寨|组|队"
    r"|路|街|道|巷|弄|大道|胡同|号|栋|幢|座|单元|室|层"
    r"|位于|地址|住址|现住|住在|坐落于|地处|家|门牌|户籍地|籍贯|籍)"
)


def match_address(folded: str, enabled, has_addr_word: bool,
                  has_digit: bool, legal_protected,
                  hits: List[RuleHit]) -> None:
    """地址族（原 match_rules 地址段 + 私密层级扩展）。"""
    # --- 地址（必含区划词或门牌尾词，无则跳过 finditer；
    #     分支B 门牌尾必含 \d，无数字段只跑分支A）
    if has_addr_word and "ADDRESS" in enabled:
        addr_re = RE_ADDRESS if has_digit else RE_ADDRESS_A
        for m in addr_re.finditer(folded):
            res = _apply_post(m.group(0), m, _post_addr, 5)
            if res is None:
                continue
            s, e, name = res
            # r468 审计 P1：r020 噪声守卫漏护规则 ADDRESS 路——NER 路与
            # ORG 路都有 _ENTITY_PREFIX_NOISE_RE 守卫，唯此处没有，实测
            # 「执行人程云名下位于合肥市瑶海区」脏键原样进映射表（r015
            # 子串召回把「执行人」切片替换，产「被青港海」类破坏）。
            # 同款守卫 + 尾段 salvage：收窄到区划锚起的干净地址，前缀
            # 角色词/人名保持可读（人名由 PERSON 路另行收治）。
            if _ENTITY_PREFIX_NOISE_RE.search(name):
                _clean_addr = _org_strip_prefix_noise(name)
                if _clean_addr is None:
                    continue
                s = e - len(_clean_addr)
                name = _clean_addr
            if name in JUDICIAL_STOPWORDS:
                continue
            # 「我辖区/本辖区/该辖区」是指示代词+泛称（谓语宾语），不是可定位的
            # 具体地址；真实地址写全名（蓬莱区某村）。不挡会与人名重叠争抢：
            # 「阿卜杜拉·热合曼系我辖区村民」里 ADDRESS 0.60 胜 PERSON 0.58，
            # 人名整体被仲裁挤掉（实测漏脱）。
            if _ADDR_PRONOUN_RE.search(name):
                continue
            # r452 审计 P2：泛指楼栋尾不是门牌地址——通用地址正则会把
            # 「张家庄村村委会旁一栋楼」整段卷入（修剪后残「会旁一栋楼」
            # 误脱）。「一/这/那/每/两/半/某+栋(楼)」是无限指楼栋。
            if re.search(r"[这那每一两半某]栋楼?$", name):
                continue
            # r954 审计 P1（能源行业审计报告实测）：地址锚「组」后缀把
            # 会计术语卷成地址——「各资产组或者资产组组」「允价值占相关
            # 资产组或者资产组组」整段进映射表（假名后术语全毁 + r015
            # 切片扩散）。判据：命中含叙述虚词/连接词即在——真实地址
            # （省市区县镇村组+道路门牌）不含这些字；「和平路」类含「和」
            # 的真地址不收「和」，方向安全。
            if _ADDR_PROSE_JUNK_RE.search(name):
                continue
            # r006：法规固定搭配（县级以上人民政府等）不作为地址命中
            if legal_protected and _overlaps_any(s, e, legal_protected):
                continue
            # r89：0.60 → 0.63。实测（202606泽丰/202607康荀共 27 处地址残留）
            # 的根因是**仲裁优先级**：地址 0.60 < 机构名 0.62，而「地址」常被
            # 「机构名」包含（…烟台市农业农村局 / …泽丰农业生产资料有限公司），
            # 仲裁按分数优先 → 机构名胜出、地址因重叠被丢 → 地址整段没脱敏。
            # 地址是准标识符（单条不唯一，但组合后风险高），机构名漏掉的代价
            # 相对低（通常与地址同段已被覆盖），故让地址优先于机构名。
            # 仍低于 ID_CARD 1.0 / PHONE 0.85 / OFFICER_NAME 0.95 等强类型。
            # r435（r008 遗留 P2）：后处理落到机关尾字（「烟台市农业农村局」
            # ——的截断+尾动词截断后的剩余）是机构名而非地址，转 ORG 走
            # 机构假名；同跨度已有 ORG 候选时仲裁合并，语义正确不再误当地址。
            # r947：公开机构白名单（Veil PUBLIC_ORGS 口径）——法院/仲裁委等
            # 公共机构名非个人信息不脱敏，ORG/ADDRESS 两路一并跳过。
            if is_public_org(name):
                continue
            if _ADDR_ORG_TAIL_RE.search(name):
                # r965 审计 P1：机构尾转换前先 salvage 前缀噪声——电视台类
                # 后缀新召回后，「能否到山东教育电视台」的介词「到」被地址
                # 前缀滑行吞进，转换成 ORG 会把「到」一并脱敏区。与主 ORG
                # 路同守卫（_ENTITY_PREFIX_NOISE_RE 触发 + 切到噪声终点），
                # 切后不足 4 字或仍含噪声则保持原样（不拒绝，防明文泄漏）。
                if _ENTITY_PREFIX_NOISE_RE.search(name):
                    _clean_org = _org_strip_prefix_noise(name)
                    if _clean_org and len(_clean_org) >= 4:
                        s = e - len(_clean_org)
                        name = _clean_org
                hits.append(RuleHit("ORG", s, e, name, 0.62))
                continue
            hits.append(RuleHit("ADDRESS", s, e, name, 0.63))

    # --- r452 大功能：地址私密层级扩展（小区/POI、独立楼栋、裸村名） ---
    # 依据 r452 搜索轮（11 层级地址模型，隐私阈值=L5 门牌号起）+ r015/r016
    # 审计证据（小区名/楼栋/镇村名残留，r009 P2 遗留）。三型全部要求
    # **地址锚**（前 30 字窗口出现区划词/道路/引导词）——花园/广场/中心/
    # 大厦这类弱后缀的日常语义太常见（购物中心/花园餐厅/市民广场），
    # 无锚必误伤；强后缀（小区/苑/山庄/别墅/庄园/园区）自带地址语义可免锚。
    if "ADDRESS" in enabled and has_addr_word:
        for m in _ADDR_PRIVACY_RE.finditer(folded):
            s, e = m.span()
            name = m.group(0)
            # r452：引导词剥离——group1 贪婪左滑会把「他住在/位于/坐落于」
            # 卷进候选（「他住在阳光花园3号楼」整段匹配），剥离后锚窗口
            # 才落在真实前文上。
            for _lead in ("住在", "位于", "坐落", "地处", "家在", "家住", "住到",
                          "现住", "住址", "地址", "户籍地", "门牌"):
                _i = name.find(_lead)
                if _i != -1 and _i < len(name) - 2:
                    s += _i + len(_lead)
                    name = name[_i + len(_lead):]
                    break
            if legal_protected and _overlaps_any(s, e, legal_protected):
                continue
            # r452：「人民政府/县政府」类机构尾「府」不是小区——match 全文
            # 含「政府」时整段是机构名，交 ORG 通道处理。
            if "政府" in m.group(0):
                continue
            # 与已有 ORG/ADDRESS 命中重叠则跳过（既有全称优先，本分支只填缝隙）
            if _overlaps_any(s, e, [(h.start, h.end) for h in hits
                                    if h.type in ("ORG", "ADDRESS")]):
                continue
            suffix = m.group(2) or ""
            strong = suffix in _ADDR_PRIVACY_STRONG
            # 锚判定：前文窗口 OR group1 自身含**形态完整的行政区划**——
            # group1 贪婪左滑常把「莱阳市」这类区划吞进候选（「莱阳市姜格庄」），
            # 区划词本身就是地址锚。r452 审计 P1：不能用泛区划正则——
            # 「我县/该市/全市/我市」（代词+区划）与「回村」（动词+村）
            # 会被误当锚，产生「我县城」「张某回村后并未在家居」类整段误脱。
            if not strong and not (
                    _addr_anchor_near(folded, s)
                    or _GROUP1_DIV_RE.search(m.group(1) or "")):
                continue
            hits.append(RuleHit("ADDRESS", s, e, name, 0.63))
        # 裸村名型：[一-龥]{1,4}村，排除通用词，需锚或强村名结构
        for m in _VILLAGE_RE.finditer(folded):
            s, e = m.span()
            name = m.group(0)
            if legal_protected and _overlaps_any(s, e, legal_protected):
                continue
            if _overlaps_any(s, e, [(h.start, h.end) for h in hits
                                    if h.type in ("ORG", "ADDRESS")]):
                continue
            if name in _VILLAGE_COMMON or name[1:] in _VILLAGE_COMMON \
                    or name[-2:] in _VILLAGE_COMMON:
                continue
            if not _addr_anchor_near(folded, s):
                continue
            hits.append(RuleHit("ADDRESS", s, e, name, 0.63))
        # r017 审计 F003：纯区划链（市+区/县+镇）——两级链免锚，单级须锚
        for m in _DIV_CHAIN_RE.finditer(folded):
            s, e = m.span()
            name = m.group(0)
            if legal_protected and _overlaps_any(s, e, legal_protected):
                continue
            if _overlaps_any(s, e, [(h.start, h.end) for h in hits
                                    if h.type in ("ORG", "ADDRESS")]):
                continue
            if _DIV_PRONOUN_RE.match(name):
                continue
            # 泛指/占位成分不是具体地址：「烟台市辖区」（{2,6} 前缀可吞
            # 区划字，烟台市辖+区）、「XX市某区」「XX市城区」类。
            if any(g in name for g in ("某", "辖区", "城区", "乡村",
                                       "城镇", "郊区", "农村")):
                continue
            # 两级链（含两个区划词）形态完整免锚；单级须前窗锚
            n_div = len(re.findall(r"(?:省|市|县|区|镇|乡|街道|社区)", name))
            if n_div < 2 and not _addr_anchor_near(folded, s):
                continue
            hits.append(RuleHit("ADDRESS", s, e, name, 0.63))

        # r022 审计 P1：单级区划裸出现补召（须在 _DIV_CHAIN_RE 之后——
        # 「仙游县榜头镇」两级链 0.63 整体优先，单级短命中若先入 hits
        # 会因重叠让位把链命中挤掉，r017 县镇链实测回归）。分支A 要求
        # 「区划+地址后缀」连用，模板句「三、蓬莱区所有…」7 案卷一致
        # 残留；补 2-3 字专名+区/县 的单级命中。泛称由前一字挡词表拦截
        # （辖区/景区/园区/社区/城区/山区/厂区/校区/本市各区…）。
        # 分数 0.55 低于 ORG 0.62/链 0.63——只收治无竞争的裸区划。
        for m in _DIV_SINGLE_RE.finditer(folded):
            if m.group(0)[-2] in _DIV_SINGLE_BLOCK:
                continue
            if _overlaps_any(m.start(), m.end(),
                             [(h.start, h.end) for h in hits
                              if h.type in ("ORG", "ADDRESS")]):
                continue
            hits.append(RuleHit("ADDRESS", m.start(), m.end(),
                                m.group(0), 0.55))
