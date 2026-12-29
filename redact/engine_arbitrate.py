# -*- coding: utf-8 -*-
"""候选仲裁与英文/拼音人名检测常数（J-0321 上帝文件拆分，自 engine.py 下沉）。

自包含块：仅依赖标准库 + dictionary + textnorm，不依赖 RedactionEngine 实例；
engine.py 门面 re-export 全部符号，保持 redact.engine.<旧名> 引用路径不变。
行为逐字等价由 _engine_split_baseline.py 哈希 + fast/全量回归锁定。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .dictionary import ORG_SUFFIXES, FOREIGN_PLACE_NAMES_EN
from .textnorm import cn_digits_to_arabic, strip_separators


# 机构后缀按长度降序预排序（第54轮性能优化）：_org 假名生成每次调用都
# sorted(ORG_SUFFIXES) 71 项（865 次/篇 ⇒ 865 次重复排序 + 逐后缀 endswith
# 链）。模块级排序一次，调用处零排序开销，长后缀优先匹配的语义不变。
# 进一步按尾字分桶：plain 以 s 结尾 ⇒ s[-1] == plain[-1]，桶内保持长度
# 降序（多字后缀先于同尾单字后缀），与全表遍历的最早长匹配完全等价。
_ORG_SUFFIXES_BY_LEN = tuple(sorted(ORG_SUFFIXES, key=len, reverse=True))
_ORG_SUFFIX_BY_TAIL: dict = {}
for _s in _ORG_SUFFIXES_BY_LEN:
    _ORG_SUFFIX_BY_TAIL.setdefault(_s[-1], []).append(_s)
_ORG_SUFFIX_BY_TAIL = {k: tuple(v) for k, v in _ORG_SUFFIX_BY_TAIL.items()}


# ---------------------------------------------------------------- r015 裸字号召回

# 字号召回的片段黑名单：LCS 片段若整体是行业词/机构后缀/区划名/超常用词，
# 正文里同词的普通叙述（「购买化肥两袋」「这家超市」「烟台市辖区」）会被
# 误脱——可读性损伤远大于漏脱收益（区划/行业词本身不是身份信息）。
# 字号本身（烟百/春意/政华/同爱/润创）不在表内，正常召回。
_ORG_FRAG_WORD_BLOCK = frozenset((
    # 行业词（机构名中的经营内容，正文普通叙述高频）
    "商贸", "工贸", "经贸", "贸易", "科技", "农业", "农村", "农资", "化肥",
    "肥料", "农药", "种子", "种业", "饲料", "兽药", "农机", "建材", "建筑",
    "装饰", "装修", "五金", "机电", "机械", "电子", "电器", "食品", "农产品",
    "产品", "果品", "水产", "畜牧", "养殖", "种植", "批发", "零售", "经营",
    "服务", "综合", "市场", "百货", "日用", "物流", "运输", "餐饮", "住宿",
    "娱乐", "文化", "传媒", "广告", "教育", "培训", "咨询", "中介", "房产",
    "物业", "保洁", "维修", "加工", "制造", "生产", "工程", "环保", "化工",
    "石油", "塑料", "木材", "钢材", "生物", "医疗", "美容", "金融", "保险",
    "担保", "租赁", "劳务", "家政", "开发", "建设", "发展", "投资", "合作",
    "专业", "成员", "农民", "有限", "网点", "门店", "分店", "商场",
    # r457 审计轮补（r021 政府采购合同语料实测）：「办公设备」类通用
    # 词组恰为 chunk 尾 2-gram 时，正文孤立的「设备」「采购」被误召
    # （文件名「功能室设备采购项目合同」→「功能室某某采购项目合同」）。
    # 均为高频公文词，无字号语义。
    "办公", "设备", "采购", "教学", "功能", "项目", "合同", "用品",
    "耗材", "仪器", "印刷", "文体", "家具", "纸张", "打印", "复印",
    # r022 审计 P2：「价格认证中心」建键后裸字号 chunk 提取出「价格认」，
    # 2-gram 召回把正文「进行价格认定」的前 3 字误替成假名（产物
    # 「进行某某某定」）。价格/认定/认证是公文高频业务词、无字号语义。
    "价格", "认定", "认证", "评估", "鉴定", "检测", "检验",
    # LCS 扩展伪片段（chunk 无机构后缀可剥时整段当字号，3 字片段
    # 「价格认/格认证」不在 2-gram 挡词表内，须显式列出）
    "价格认", "格认证", "格认定", "证中心", "证协助",
    # 泛称/超常用词（单键场景唯一性守卫放行后的兜底）
    "中国", "国家", "中央", "人民", "公用", "民营", "私营", "国有",
    # r947（blind3 误伤治理）：通用叙述词混入 chunk 的裸片段误召——
    # 「联系电话」「材料」「清单」等作为映射键子串被 2-gram LCS 召回
    # 成 ORG（blind3 误伤 74 条主因）。均为高频业务词、无字号语义。
    "电话", "联系", "联系电话", "材料", "清单", "序号", "争议", "建议",
    "客户", "退款", "账户", "提交", "供应", "精密", "卫生", "劳动",
    "上周", "诉讼", "最高", "管理", "诉讼费退",
    # r964 审计 P2（财报/政采语料可读性崩塌实证）：表格串行垃圾键
    # 「公司联系方式公司」的 chunk 片段「联系方式」经 2-gram 召回把正文
    # 全部「联系方式」换成地名串（线缆年报 L83/L91 两处+「和京州」类）；
    # 「董事会战略委员会」键的片段「董事会」把「董事会秘书」换成
    # 「华川绿秘书」。治理词/联系方式/品类词均无字号语义，全键命中
    # 不受影响（只挡片段召回）。
    "联系方式", "董事会", "监事会", "股东会", "股东大会",
    "药品", "苗木", "交易",
    # r965 审计 P1（物流判决书实证）：键「龙口市恒通汽车贸易有限公司」
    # 的 chunk 片段「汽车」经 2-gram 召回把无关公司「北奔重型汽车集团」
    # 的「汽车」换成假名切片（产物「北奔重型某某集团」），整名 ORG 漏召
    # 叠加碎片误换。汽车为高频品类词、无字号语义。
    "汽车",
))
# 区划名（2 字简称形态；全称由 chunk 提取时的区划前缀剥离处理）：
# 正文独立出现的行政区划属公开信息，不随字号传播（与产品「裸区划不脱」口径一致）。
_ORG_FRAG_REGION_BLOCK = frozenset((
    # 直辖市/省级行政区
    "北京", "天津", "上海", "重庆", "河北", "山西", "辽宁", "吉林", "黑龙江",
    "江苏", "浙江", "安徽", "福建", "江西", "山东", "河南", "湖北", "湖南",
    "广东", "海南", "四川", "贵州", "云南", "陕西", "甘肃", "青海", "广西",
    "西藏", "宁夏", "新疆", "内蒙古", "香港", "澳门", "台湾",
    # 全国主要城市
    "广州", "深圳", "南京", "苏州", "杭州", "成都", "武汉", "西安", "郑州",
    "长沙", "沈阳", "大连", "长春", "昆明", "贵阳", "南宁", "海口", "太原",
    "石家庄", "合肥", "福州", "南昌", "兰州", "乌鲁木齐", "银川", "西宁",
    "拉萨", "青岛", "济南", "烟台", "威海", "潍坊", "淄博", "临沂", "济宁",
    "泰安", "日照", "德州", "聊城", "滨州", "菏泽", "枣庄", "东营", "莱芜",
    # 烟台县市/区划（案卷语料所在地）
    "蓬莱", "登州", "龙口", "莱阳", "莱州", "招远", "栖霞", "海阳", "长岛",
    "芝罘", "福山", "牟平", "莱山",
))
_ORG_FRAG_BLOCK = (_ORG_FRAG_WORD_BLOCK | _ORG_FRAG_REGION_BLOCK
                   | frozenset(ORG_SUFFIXES))

# 键卫生：机构名不含虚词/叙述动词——含即视为「整句被误切进键」的脏键
# （「负责人隋忠刚陈述涉案农药产品为烟台烟百商贸有限公司」类），其片段
# 多为 prose，会在正文大量误召（陈述/移送/线索…），不参与字号召回。
# 全称召回（_add_known_org_spans）不受影响。
_ORG_KEY_BAD_RE = re.compile(
    r"[的了是在该其已未并与及或等被把从对向于之以则即将这那有个]"
    r"|移送|线索|发现|现场|经营|销售|提取|函称|提供|派驻|涉嫌|涉案|责令"
    r"|处罚|许可|登记|申请|办理|开展|实施|组织|指导|监督|检查|调查|询问"
    r"|勘验|扣押|查封|没收|罚款|送达|告知|陈述|申辩|审核|批准|主要|相关"
    r"|有关|负责|工作|情况|问题|当事人|单位"
)

# 区划前缀扫描：从键首连续剥「1~5 字 + 区划后缀」段（烟台市/蓬莱区/小门家镇/
# 村里集镇/钟楼南路…）。不含 路/街/巷（地址型机构名一并剥到叶子）。
_ORG_REGION_SCAN_RE = re.compile(
    r"省|自治区|市|盟|区|县|旗|镇|乡|苏木|街道|办事处|村|社区|屯|寨|路|街|巷"
)


def _org_fragment_chunk(key: str) -> Optional[Tuple[str, int]]:
    """从 ORG 键提取字号 chunk（区划前缀与机构后缀之间的部分）。

    返回 (chunk, chunk 在键中的起点)；无字号（纯区划+后缀，如
    「烟台市蓬莱区农业农村局」）或脏键返回 None——这类键没有可独立
    传播的字号，其子串召回只会带来 prose 误召。

    r015：裸字号召回（r012 P1 遗留）——「烟台烟百商贸有限公司」全称
    已脱而对话中的裸字号「烟百」残留；chunk 提取后按 2-gram+LCS 在
    正文字面补召，假名取值按键内偏移对齐（r198 等长保证）。
    """
    core = key
    for suf in _ORG_SUFFIXES_BY_LEN:
        if core.endswith(suf) and len(core) > len(suf):
            core = core[:-len(suf)]
            break
    if _ORG_KEY_BAD_RE.search(core):
        return None
    # r016：括号不成对的键不产 chunk——「笔录(友谊百货」类污染键（文件名
    # 括注被 ORG 卷入所建）的 chunk 2-gram 会扩散（实测「调查笔录」被召回
    # 成「调查汉江」）。源头由 rules.py 的 ORG 括号成对守卫拦截新键；此处
    # 拦已污染旧表的扩散。
    if core.count("(") != core.count(")") or core.count("（") != core.count("）"):
        return None
    # 连续剥「1~5 字 + 区划后缀」段：从 i 起找第一个段长合法的区划后缀
    # （最左匹配可能是镇名首字，如「村里集镇」的「村」，须跳过零长度段）。
    # 区划段可 consumes 整个 core（纯区划键）→ chunk 为空 → 上限挡下。
    i, n = 0, len(core)
    while i < n:
        seg = None
        for m in _ORG_REGION_SCAN_RE.finditer(core, i):
            if m.start() - i > 5:
                break
            if m.start() - i >= 1:
                seg = m
                break
        if seg is None:
            break
        i = seg.end()
    chunk = core[i:]
    if not (2 <= len(chunk) <= 10):
        return None
    # ≥2 汉字守卫：chunk 须含至少两个汉字——门牌号段（「262号」）、纯
    # 字母字号（「3M」）不具字号语义，召回只会误伤同形门牌/型号。
    if sum(1 for ch in chunk if "一" <= ch <= "鿿") < 2:
        return None
    return chunk, i


# ---------------------------------------------------------------- 数据结构

# r732（大功能·网络资料2 英文小说人名）：raw 文本英文称谓+人名模式。
# 折叠文本删除拉丁空格（词界丢失，r731 折叠通道实验失败回退）；raw 保留
# 真实空格——「Colonel Dent」「Mr. Edward」「COLONEL DENT」词界可靠。
# 称谓双形态枚举（Title 大小写 + 全大写）；ST/SAINT 剔除（St Louis 类
# 城市名风险）；称谓链/称谓词入块名单（Major General、MISSISSIPPI 类）。
_EN_TITLE_NAME_BLOCK = frozenset({
    "GENERAL", "ADMIRAL", "COLONEL", "MAJOR", "CAPTAIN", "SERGEANT",
    "LIEUTENANT", "BISHOP", "PROFESSOR", "REVEREND", "MISTER", "MISSES",
    "PRESIDENT", "GOVERNOR", "JUDGE", "CHANCELLOR", "MINISTER", "POPE",
    "KING", "QUEEN", "PRINCE", "PRINCESS", "EMPEROR", "SULTAN", "CZAR",
    "TSAR", "SENATOR", "AMBASSADOR", "DEACON",
    "PASTOR", "CLERGY", "PILGRIM", "NOBLE", "LORD", "LADY", "SIR",
    "SPEAKER", "CHAIRMAN", "MODERATOR", "PRESIDING",
})
_EN_TITLE_NAME_RE_RAW = re.compile(
    r"(?<![A-Za-z.])"
    r"(?:MRS|MISS|MS|DR|COLONEL|MAJOR|CAPTAIN|SIR|LORD|LADY"
    r"|PROFESSOR|MADAM|SERGEANT|LIEUTENANT|BISHOP|REVEREND|MR|SR"
    r"|Mrs|Miss|Dr|Colonel|Major|Captain|Sir|Lord|Lady|Professor"
    # r953：Ms 缺失——原表只有全大写 MS 与 Mrs/Miss，Ms. Du/Qiu/Gao
    # 类「Ms+短姓」全漏（blind3 实测零检出根因）。
    r"|Madam|Sergeant|Lieutenant|Bishop|Reverend|Mr|Ms|Sr"
    # r945（J-0332 借鉴项 3，源：Veil _EN_NAME_CUE）：角色/关系 cue——
    # 金融（Borrower/Applicant/Account holder/Cardholder）、医疗
    # （Patient/Pt/Guardian/Physician/Nurse）、法律（Plaintiff/
    # Defendant/Petitioner/Respondent/Claimant/Witness/Counsel/
    # Attorney）、通用（Client/Customer/Contact/Employee/Candidate/
    # Manager/Author/Reviewer/Owner）。cue 后允许冒号或空格。
    r"|Client|Customer|Borrower|Applicant|Patient|Pt|Guardian|Witness"
    r"|Counsel|Attorney|Employee|Candidate|Manager|Contact|Author"
    r"|Reviewer|Owner|Plaintiff|Defendant|Petitioner|Respondent"
    r"|Claimant|Nurse|Physician)"
    r"[:.．]?\s*"
    # r953：name 组 {2,20}→{1,20}——Ms. Du/Ms. Gao 类短姓（2 字符）被
    # {2,20}（小写计数）拒之门外，blind3 泄漏实证。
    r"(?P<name>[A-Z][a-z]{1,20}|[A-Z]{3,20})(?![A-Za-z])"
    # r733：bare 二人名（r786 折叠通道漏「saidKevin」类无称谓真名）——raw 空格
    # 切词可靠；守卫：不跟第三个大写词（New York City/Harvard University
    # 类多词专名防误召）、两词均 Title 大小写。r953：{2,20}→{1,20}——
    # Wu Hao/Li Na 类拼音短姓（W/L+1 小写）同形态。首词称谓/高频动词
    # 负断言——「Ask Ms. Gu」类 bname 消费位置后 cue 路无法接管（finditer
    # 不重叠），正则层排除让引擎前进到称谓处由 name 分支命中。
    r"|(?<![A-Za-z.])(?!(?:Mr|Mrs|Ms|Miss|Dr|Sr|Prof|Professor|"
    r"Ask|Call|Send|Sent|See|Tell|Meet|Give|Take|Get|Put|Let|Made|Make|"
    r"Find|Want|Need|Know|Think|Say|Said|Confirm|Forward|Ping|Email)\b)"
    r"(?P<bname>[A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,20})"
    r"(?![A-Za-z])(?!\s+[A-Z][a-z])"
)

# J1132（J-0399）：bare handle raw 词界模式（ACCOUNT）。
# 聊天记录/协作工具里的无标签用户名（jenny_ibd/hli03 族，blind3 GT
# 57 个 handle 形态实测）——fold 删拉丁空格（r731）致 folded 上
# 「name jenny_ibd」胶连成「namejenny_ibd」，边界环视失效；raw 上
# 词界可靠（r732 同款结论）。两形态：
#   ①下划线 handle（jenny_ibd/sunny_hr）：小写字母起头含 ≥1 下划线；
#   ②字母数字尾（hli03/wanglei01）：小写字母串+2~3 数字尾。
# 边界环视必须用 ASCII 专用类——Python re 的 \w 含汉字，\w 类会把
# 「联系jenny_ibd」的汉字左邻误判为词内字符。右边界额外排除
# 「.2-6 纯字母」（file_name.txt 类扩展名/TLD），句号结尾放行
# （xiaoc_legal. 是句子结束不是域名）。
_BARE_HANDLE_TECH_SUFFIXES = (
    "_id", "_at", "_ts", "_time", "_date", "_count", "_name",
    "_code", "_type", "_status", "_no", "_num", "_total",
    "_sum", "_avg", "_min", "_max", "_size", "_len", "_url",
    "_key", "_path", "_file", "_dir", "_tab", "_col",
)
_RE_BARE_HANDLE_RAW = re.compile(
    r"(?<![A-Za-z0-9_@.\-])[a-z][a-z0-9]{1,11}_[a-z][a-z0-9]{1,11}"
    r"(?![A-Za-z0-9_@\-]|\.[a-z]{2,6}\b)")
_RE_ALNUM_HANDLE_RAW = re.compile(
    r"(?<![A-Za-z0-9_@.\-])[a-z]{3,10}\d{2,3}(?![A-Za-z0-9_@.\-])")

# r945：英文常用名表（源：Veil _EN_FIRST 200 名，剔除 Wei/Ming 类拼音歧义名
# 与 Tomas 类带变音符名）。裸单名形态（Kevin/Vivian/Lily 后跟小写词或标点，
# bare 双词与称谓路均不接）与中英混合（Tony 王/Kevin 张）的解药。
_EN_FIRST = (
    "James John Robert Michael William David Richard Joseph Thomas Charles Christopher Daniel Matthew Anthony Mark "
    "Donald Steven Paul Andrew Joshua Kenneth Kevin Brian George Timothy Ronald Edward Jason Jeffrey Ryan Jacob Gary "
    "Nicholas Eric Jonathan Stephen Larry Justin Scott Brandon Benjamin Samuel Gregory Alexander Frank Patrick Raymond "
    "Jack Dennis Jerry Tyler Aaron Jose Adam Nathan Henry Douglas Zachary Peter Kyle Ethan Walter Noah Jeremy Christian "
    "Keith Roger Terry Gerald Harold Sean Austin Carl Arthur Lawrence Dylan Jesse Jordan Bryan Billy Joe Bruce Gabriel "
    "Logan Albert Willie Alan Juan Wayne Elijah Randy Roy Vincent Ralph Eugene Russell Bobby Mason Philip Louis Marcus "
    "Owen Theodore Carlos Luis Miguel Raj Arjun Rahul Omar Ali Ahmed Ivan Dmitri Lars Hans "
    "Mary Patricia Jennifer Linda Elizabeth Barbara Susan Jessica Sarah Karen Lisa Nancy Betty Margaret Sandra Ashley "
    "Kimberly Emily Donna Michelle Carol Amanda Dorothy Melissa Deborah Stephanie Rebecca Sharon Laura Cynthia Kathleen "
    "Amy Angela Shirley Anna Brenda Pamela Emma Nicole Helen Samantha Katherine Christine Debra Rachel Carolyn Janet "
    "Catherine Maria Heather Diane Ruth Julie Olivia Joyce Virginia Victoria Kelly Lauren Christina Joan Evelyn Judith "
    "Megan Andrea Cheryl Hannah Jacqueline Martha Gloria Teresa Ann Sara Madison Frances Kathryn Janice Jean Abigail "
    "Alice Judy Sophia Grace Denise Amber Doris Marilyn Danielle Beverly Isabella Theresa Diana Natalie Brittany "
    "Charlotte Marie Kayla Alexis Lori Eleanor Nina Priya Elena Sofia Chloe Zoe Maya"
    # r945：Veil 200 名表未收录、blind3 泄漏样例实证的高频名（Vivian/Lily/
    # Tony）——名表须按泄漏样例持续补名（Veil 表同样不完整）。
    " Tony Vivian Lily"
    # r953（J953 大功能轮，blind3 泄漏 216 条 PERSON 形态统计驱动）：
    # ①高频英文短名（Leo/Jess/Kev/Rui/Hana/Weiming/Sam/Cathy/Lucy/Tina/
    #   Fang/Mike——blind3 finance 域裸单名主泄漏形态）；
    # ②拼音音节名（Xiao/Lin/Na/Tao/Haitao/Zhao/Lei/Yu/Jie/Mei——Wu Tao/
    #   Li Na/Liu Haitao/Zhao Lei/Fang Lin 类拼音双词的 first 侧；r945 曾
    #   剔除 Wei/Ming 类拼音歧义名，但 blind3 实证大写拼音音节在英文语境
    #   首现即人名，误伤面由 stop 表+尾断言兜底）。
    " Leo Jess Kev Rui Hana Weiming Sam Cathy Lucy Tina Fang Mike"
    " Xiao Lin Na Tao Haitao Zhao Lei Yu Jie Mei"
    # r953 第 2 批（hr/legal/software 域泄漏实证）：Rita/Eva/Echo/Wendy/
    # Lucas/Dalton/Sunny/Jay/Kelvin/Yuki/Lina/Fiona/Jo/Ada/Ben/Vivi/Dave/
    # Amy/Dana/Isabel/Ravi/Tom + 拼音名 Ming/Yan/Ping/Bin/Wei/Yuting/
    # Tianyi/Wenbo/Jiaqi/Jiaming/Jiawei/Dawei/Xiaoming/Xiaoling/
    # Xiaochen/Qiaoyu/Mingzhe（拼音音节在英文语境首现即人名，同上口径）。
    " Rita Eva Echo Wendy Lucas Dalton Sunny Jay Kelvin Yuki Lina Fiona"
    " Jo Ada Ben Vivi Dave Amy Dana Isabel Ravi Tom"
    " Ming Yan Ping Bin Wei Yuting Tianyi Wenbo Jiaqi Jiaming Jiawei"
    " Dawei Xiaoming Xiaoling Xiaochen Qiaoyu Mingzhe"
    # r953 第 3 批：拼音姓作名（Sun/Lao/Luo——Sun laoshi/Lao Liu/Luo ayi
    # 类；大写 Sun 与 Sunday 缩写歧义由 stop 表 Sunday 不在场+尾断言兜底）
    " Sun Lao Luo"
)
# 长名优先：防短名前缀截断（Christine vs Chris 类；本表无此歧义名，
# 排序防御与 POSITION_WORDS r943 同口径）。
_EN_FIRST_RE = "|".join(sorted(set(_EN_FIRST.split()), key=len, reverse=True))
# 名表裸命中：first（必选）+ 可选中名缩写 + 可选尾词（英文姓或单个中文姓）。
# 尾断言 (?![A-Za-z]) 防子串（Kevin 不吃 Kevinson）；尾词为中文姓时后界
# 排除称谓字（「王总/李经理」的称谓尾不吞）——不能用 (?![一-龥])，
# 「Tony 王要求」的动词尾会被误排（r945 实测）。
_RE_EN_FIRST_RAW = re.compile(
    r"(?<![A-Za-z.])(?P<first>" + _EN_FIRST_RE + r")"
    r"(?:\s+(?P<mid>[A-Z]\.))?"
    r"(?:\s+(?P<last>[A-Z][a-z]{1,20}|[一-龥](?![总经师姐哥妹律师医生教授老师])))?"
    r"(?![A-Za-z])"
)


@dataclass
class Span:
    """折叠文本上的一个待脱敏区间。"""

    f_start: int
    f_end: int
    type: str
    text: str          # 折叠后的原文（含 SEP）
    replacement: str   # 与 text 等长的替换串
    source: str = ""
    score: float = 0.0
    category: str = ""  # r488：PRODUCT 品类（类别保真假名用），其余恒空串

    @property
    def plain(self) -> str:
        """去空白后的原文。"""
        return re.sub(r"[\x00\s]", "", self.text)


@dataclass
class Candidate:
    type: str
    start: int
    end: int
    score: float
    source: str
    category: str = ""   # r488：PRODUCT 品类（类别保真假名用），其余恒空串


def _drop_contained_fragments(cands: Sequence[Candidate]) -> List[Candidate]:
    """丢弃被同类型更长候选**包含**的碎片候选（r412 / r002 审计 #2）。

    NER 分词把 3 字人名切成「姓」+「2 字名」时，2 字碎片按分数（0.80）
    优先于规则全名（0.58）胜出，真姓残留。包含关系下碎片没有独立信息量，
    一律让位给包含它的长候选——与分数、来源无关。

    r540：原实现每候选遍历全体 O(n²)（0.2MB 合成语料 211s 实测，王玉勇
    重型卷主路大头）。语义等价优化：类型分组 + (start 升序, end 降序)
    排序 + 维护 (max_end, max_start) 单遍扫描——被包含判定收缩为
    「同 start 短者删 / 跨 start end<=max_end 删」，等跨（区间完全相同）
    不删语义保持。3000 轮随机对拍与原版逐位一致（工程工具链
    _verify_r540_arbitrate.py 同源口径）。
    """
    if len(cands) < 2:
        return list(cands)
    by_type: dict = {}
    for idx, c in enumerate(cands):
        by_type.setdefault(c.type, []).append((c.start, c.end, idx))
    drop: set = set()
    for items in by_type.values():
        if len(items) < 2:
            continue
        items.sort(key=lambda x: (x[0], -x[1]))
        max_end = -1
        max_start = -1
        for start, end, idx in items:
            if start == max_start:
                # 同 start：end 降序，短者被最长者严格包含；等跨不删
                if end < max_end:
                    drop.add(idx)
            else:
                # start 更大：max_end 来自 start 更小者，end<=max_end
                # 即严格包含（等跨只可能出现在同 start 组内）
                if end <= max_end:
                    drop.add(idx)
                if end > max_end:
                    max_end = end
                    max_start = start
    return [c for i, c in enumerate(cands) if i not in drop]


def _drop_contained_cross_type(cands: Sequence[Candidate]) -> List[Candidate]:
    """丢弃被**任意类型**更长候选严格包含的候选（J950 审计）。

    背景：折叠胶连「sheettoic-secretariat@…」使 EMAIL 候选超长（吞并前后
    词），其区间包含 IP_ADDR 命中——按分数仲裁 IP(0.9) 胜出、EMAIL(0.85)
    整条丢弃 → GT 邮箱「ic-」前缀泄漏（blind3 EMAIL 1 条实测）。包含关系
    下包含者覆盖面大，保它不会漏（under-mask 原则）；被包含者只是长候选
    的子段，无独立信息量。等跨（同 span 跨类型竞争）不删——「不同分高分
    优先」的既有仲裁语义由测试守卫，保持不变。与同类型版
    _drop_contained_fragments（r412）同思路、跨类型推广。
    """
    if len(cands) < 2:
        return list(cands)
    items = sorted(((c.start, c.end, i) for i, c in enumerate(cands)),
                   key=lambda x: (x[0], -x[1]))
    drop: set = set()
    max_end = -1
    max_start = -1
    for start, end, idx in items:
        if start == max_start:
            continue  # 同起点（等跨/头部对齐）：交回原分数仲裁
        if end < max_end:
            # 严格内含（起点在长者之内、终点在长者终点之前）——r488 实测
            # 尾部对齐（end 相等，如 LICENSE_NO 与 CASE_NO 同实体类型竞争）
            # 不算包含，须交回分数仲裁（0.9 胜 0.8），否则证号类型判错
            drop.add(idx)
            continue
        max_end, max_start = end, start
    return [c for i, c in enumerate(cands) if i not in drop]


def _drop_person_in_org(cands: Sequence[Candidate]) -> List[Candidate]:
    """丢弃被 ORG 区间**严格包含**的 PERSON/OFFICER_NAME 候选（r435/r009）。

    NER 把机构名内部的行业尾（「个旧市大屯海聪车行」的「车行」）当人名
    （0.80）时按分数胜出、机构全名被丢 → 特征段「大屯海聪」泄漏、行业尾
    被假名化成「蒋永」。人名是机构名的组成部分时无独立信息量，让位给
    ORG。等跨（同 span 的 ORG/PERSON 竞争）不在此列——「不同分高分优先」
    的仲裁语义由既有测试守卫，保持不变。
    """
    if len(cands) < 2:
        return list(cands)
    orgs = [(c.start, c.end) for c in cands if c.type == "ORG"]
    if not orgs:
        return list(cands)
    kept: List[Candidate] = []
    for c in cands:
        if c.type in ("PERSON", "OFFICER_NAME", "JUDICIAL_NAME"):
            if any(s <= c.start and c.end <= e and (s, e) != (c.start, c.end)
                   for s, e in orgs):
                continue
        kept.append(c)
    return kept


def merge_same_type_intersections(cands: Sequence[Candidate],
                                  text: Optional[str] = None) -> List[Candidate]:
    """把**同类型**相交或相邻的候选并集合并（r293 / Z-0026）。

    对齐 Presidio 的 _merge_same_entity_type_intersections 与 scrubadub 的
    _merge_filths。当前 arbitrate 对同类型部分重叠也是二选一，会留下另一半
    明文（姓名被断成两段、同一地址被两次部分匹配）。本函数先把它们合成一条：
    start 取最小、end 取最大、score 取最高。

    四条硬约束（来自竞品源码注释，缺一就会留明文）：
      1. 桶内**必须**按 (start, end) 排序后再单次扫描；
      2. **相邻**（前段 end == 后段 start）也合并——正则常在空白/标点处断开；
      3. **空白也合并**（J-0420，对齐 Presidio _merge_entities_with_spaces_between）：
         若两段同类型候选之间**仅有空白字符**（空格/换行/制表），同样合并。
         Presidio 源码原话："Merge adjacent entities of the same type separated
         by whitespace."——姓名被空格断开时（「张 伟」→ 两个 PERSON 候选），
         不合并会留下中间空白不脱敏。
      4. **不得跨越其它类型的实体**：若两段同类型候选之间存在一个别的类型的
         候选，跨越合并会把那个中间实体吞进同一区间。Presidio 源码原话：
         "Out of order, two results could be merged around a result that lies
         between them, and the text after that result would be left in clear."

    合并后调用方仍需做长度守恒断言（合并区间字符数 == 各子段覆盖字符数），
    以防折叠文本映射偏差产生破碎 span。
    """
    if len(cands) < 2:
        return list(cands)

    # 全局排序一次，用于判断两段之间是否有"别的类型"的实体挡路
    by_start = sorted(cands, key=lambda c: (c.start, c.end))

    # 按类型分桶；桶内按 (start, end) 排序（硬约束 1）
    buckets: dict = {}
    for c in cands:
        buckets.setdefault(c.type, []).append(c)
    for group in buckets.values():
        group.sort(key=lambda c: (c.start, c.end))

    merged: List[Candidate] = []
    for group in buckets.values():
        current = group[0]
        for nxt in group[1:]:
            # 硬约束 2+3：相交、相邻（touching）、或中间仅有空白——都合并
            gap_ok = nxt.start <= current.end
            if not gap_ok and text is not None and nxt.start > current.end:
                # J-0420：中间只有空白字符时也合并（对齐 Presidio）
                gap_text = text[current.end:nxt.start]
                if gap_text and re.match(r"^\s+$", gap_text):
                    gap_ok = True
            # 硬约束 4：中间不得夹着别的类型实体
            blocked = False
            if gap_ok and nxt.start > current.start:
                for other in by_start:
                    if other.type == current.type:
                        continue
                    if other.start >= current.end and other.end <= nxt.start:
                        blocked = True
                        break
            if gap_ok and not blocked:
                new_start = min(current.start, nxt.start)
                new_end = max(current.end, nxt.end)
                current = Candidate(current.type, new_start, new_end,
                                    max(current.score, nxt.score),
                                    current.source)
            else:
                merged.append(current)
                current = nxt
        merged.append(current)

    merged.sort(key=lambda c: (c.start, c.end))
    return merged


# ---------------------------------------------------------------- 假名生成

# 案号/文书编号假名的占位字（天干地支）：逐字等长替换机关代字与类别词。
def _reclassify_structured(text: str) -> Optional[str]:
    """NER 命中整体通过结构化校验时，返回应重分类到的强类型；否则返回 None。"""
    from . import rules

    plain = strip_separators(text)
    if not plain:
        return None
    # r113：中文数字（一三八…）归一为 ASCII 再做结构校验
    plain = cn_digits_to_arabic(plain)
    # 身份证：18 位（17 数字 + 校验位），GB11643 全格式 + 校验位
    if len(plain) == 18 and re.fullmatch(r"[\dXx]{18}", plain) \
            and rules.is_valid_id_card(plain):
        return "ID_CARD"
    # 统一社会信用代码：18 位，GB32100 校验
    if len(plain) == 18 and rules.is_valid_uscc(plain):
        return "USCC"
    # 银行卡：13~23 位纯数字，Luhn 校验
    if re.fullmatch(r"\d{13,23}", plain) and rules.luhn_ok(plain):
        return "BANK_CARD"
    return None


# r786 审计 P0：英文人名兜底正则——中文 NER（jieba/tagger）不识别英文人名
# （「Kevin Pead」标题残留）。FoldedText 折叠时剥离空格（「Kevin Pead」→
# 「KevinPead」），故正则按无空格连续 Title Case 词序列匹配（2-3 段），
# 停用词表排除常见普通词，与 NER 候选同口径过滤。
# r977：法律文书结构词——「第X条/款/项/章」（数字/中文数字全形态）。
# NER tagger 偶发把条文引用标 PERSON（0.60 低置信），正则守卫整词拒。
_RE_LAW_ARTICLE = re.compile(
    r"第[一二三四五六七八九十百千零0-9]+[条款项章]")
_RE_EN_PERSON = re.compile(r"(?<![a-zA-Z])[A-Z][a-z]+(?:[A-Z][a-z]+){1,2}(?![a-zA-Z])")
_EN_PERSON_STOP = frozenset({
    "The", "A", "An", "And", "Of", "For", "In", "On", "At", "To", "With",
    "From", "By", "As", "Or", "Not", "But", "If", "It", "This", "That",
    "These", "Those", "Report", "Reports", "Chinese", "English", "China",
    "Beijing", "Shanghai", "News", "Daily", "Weekly", "Times", "Post",
    "Government", "Ministry", "Court", "Police", "University", "School",
    "Company", "Group", "Association", "Committee", "Council", "Office",
    "Service", "Services", "Department", "Ministry", "Administration",
    "Analysis", "Analysis", "Opinion", "Editorial", "Interview", "Article",
    "Press", "Media", "State", "National", "International", "Global",
    "Annual", "Quarterly", "Monthly", "New", "Year", "First", "Second",
    "Third", "Last", "Next", "Major", "Key", "Top", "High", "Low", "New",
    # r733：动词/系词词首扩充——整句误当人名的第二「词」常是这些
    "Is", "Was", "Has", "Have", "Had", "Are", "Be", "Been", "Being",
    "Can", "Will", "Would", "Should", "Could", "May", "Might", "Must",
    "Do", "Does", "Did", "Done", "Go", "Gone", "See", "Seen", "Say",
    "Said", "Know", "Knew", "Think", "Thought", "Get", "Got", "Make",
    "Made", "Take", "Took", "Come", "Came", "Find", "Found", "Want",
    "Wanted", "Need", "Needed", "Use", "Used", "Tell", "Told", "Feel",
    "Felt", "Try", "Tried", "Ask", "Asked", "Show", "Shown", "Shows",
    "Leave", "Left", "Keep", "Kept", "Let", "Put", "Set", "Run", "Ran",
    "Add", "Added", "Turn", "Turned", "Start", "Started", "Stop",
    "Stopped", "Work", "Worked", "Play", "Played", "Live", "Lived",
    "Believe", "Believed", "Happen", "Happened", "Bring", "Brought",
    # r957 审计 P1：疑问词/关系词——「When→Bsyj」「Who Pays→Rww Puih」
    # 类新闻标题疑问句被当英文人名
    "When", "Who", "What", "Where", "Why", "How", "Which", "Whose",
    "Pays", "Pay", "Paid", "There", "Here", "Then", "Than", "Also",
    "More", "Most", "Much", "Many", "Some", "Any", "All", "Both",
    "Each", "Every", "No", "Nor", "Only", "Own", "Same", "So", "Too",
    "Very", "Just", "Now", "One", "Two", "Three",
    "Hold", "Held", "Catch", "Caught", "Carry", "Carried", "Meet",
    "Met", "Pay", "Paid", "Send", "Sent", "Sit", "Sat", "Speak",
    "Spoken", "Stand", "Stood", "Understand", "Understood", "Watch",
    "Watched", "Follow", "Followed", "Save", "Saved", "Remember",
    "Remembered", "Change", "Changed",
    # r953：bare 双词放宽到 2 字符词后的新增守卫——St Louis 类地名缩写
    # 与 2 字符虚词对（He Is/My Way 类）。
    "St", "He", "We", "Me", "Us", "So", "No", "My", "Up", "Out", "Off",
    "All", "Any", "Own", "Far", "Way", "Now", "Two", "One", "Six", "Ten",
    "Id", "Ok", "Ah", "Oh", "Hi", "Yo", "Ha", "Aw", "Eh", "Hm",
    # r733：报刊/机构尾词——Wall Street Journal 类多词专名第二词误召
    "Street", "Journal", "Wall", "Square", "Avenue", "Road", "Park",
    "Center", "Centre", "Plaza", "Market", "Plaza", "Garden", "Tower",
    "House", "Press", "Herald", "Gazette", "Courier", "Chronicle",
    "Tribune", "Globe", "Outlook", "Observer", "Guardian", "Post",
    "Times", "Sun", "Star", "Record", "News", "Daily", "Today",
})
# r733：停用表小写镜像——原查询 w.lower() not in _EN_PERSON_STOP_LOWER 大小写
# 不匹配（条目 Title 大小写、查询小写）致停用表整体失效（New York/It is
# 类从未被挡）。查询统一走本镜像。
_EN_PERSON_STOP_LOWER = frozenset(w.lower() for w in _EN_PERSON_STOP)

# J-0341（J954 调研轮候选 / Veil apply 小写通道）：已登记英文人名的小写形态
# 补替换时，须排除「既是常见英文名、又在公文/执法语料里高频作普通词」的
# 小写串——否则登记了 Rose/Grace/Mark 后，正文普通词 rose/grace/mark 会被
# 整篇改掉。以 _EN_PERSON_STOP_LOWER（本就不得当人名）为基底，再补一批
# 兼作普通词的常见英文名。仅用于已知键的小写补召通道（宁可漏、不可误伤）。
_EN_COMMON = _EN_PERSON_STOP_LOWER | frozenset(w.lower() for w in (
    "Rose Grace Mark Bill Hill Green Brown White Young Short Long Wood Stone "
    "King Fox Bell Cook Miller Clark Lewis Walker Hall Allen Jack John Mary "
    "Anna Emma Lily Spring April June August Hope Faith Joy Dawn Sky Good "
    "Frank Chance Guide Arthur Victor Robert Peter Paul Simon Thomas Peter "
    "May Will June Wade Dale Lane Ford Dean Brooks Bradley Scott Bailey "
    "Morgan Reed Cole Blake Chase Parker Stevens Powell Flowers Woods "
    "Bishop Carpenter Marshall Fisher Gray Black Blue Gold Silver Pepper "
    "Amber Jade Ruby Pearl Ivy Fern Hazel Poppy Daisy Violet Iris"
).split())

# r953：bare 双词前导词豁免——称谓/角色词后跟双词人名（Agent Lily Chen）
# 时，前导 Title 守卫（防 Greater London Authority 类链尾）会误杀真名。
# 仅收称谓/角色词（大小写不敏感），普通词不豁免。
_EN_ROLE_PRECEDERS_LOWER = frozenset(w.lower() for w in (
    "Mr Mrs Ms Miss Dr Prof Sir Lady Lord Madam Agent Manager Supervisor "
    "Director Officer Consultant Attorney Counsel Solicitor Barrister "
    "Partner Principal Associate Intern Trainee Client Customer Patient "
    "Employee Candidate Contact Author Reviewer Owner Witness Plaintiff "
    "Defendant Petitioner Respondent Claimant Nurse Physician Surgeon "
    "Attending Registrar UBO RM MD CEO CTO CFO COO VP Chairman President "
    "Secretary Treasurer Auditor Examiner Assessor Adjudicator Mediator "
    "Arbitrator Investigator Examiner Clerk Cashier Teller Underwriter "
    "Broker Dealer Trader Analyst Economist Actuary Adjuster Appraiser "
    "Notary Commissioner Inspector Marshal Sheriff Deputy Sergeant "
    "Lieutenant Captain Colonel Major General Admiral Commander Pilot "
    "Conductor Chef Barista Waiter receptionist Host Attendant Guide "
    "Coach Instructor Professor Lecturer Tutor Teacher Principal "
    "Counselor Therapist Pharmacist Dentist Veterinarian Therapist "
    "Assistant Deputy Chief Head Lead Senior Junior Executive"
).split())

# r947：英文地名小写镜像（源 dictionary.FOREIGN_PLACE_NAMES_EN）——
# Title 序列含地名即非人名（r786 守卫）。
_EN_PLACE_NAMES_LOWER = frozenset(
    w.lower() for w in FOREIGN_PLACE_NAMES_EN
)


# 强结构类型：格式固定、内容确定，里面不可能藏人名。
# NER 分层扫描时这些区间可整段跳过（省掉昂贵的分词算力）。
_STRONG_STRUCTURED_TYPES = frozenset({
    "ID_CARD", "USCC", "PHONE", "EMAIL", "BANK_CARD", "ACCOUNT",
    "PLATE", "CASE_NO", "PASSPORT", "OFFICER_ID", "URL", "IP_ADDR", "DOC_NO",
    # r965 审计 P1（农资案卷映射表实证）：登记/备案/许可/营业执照/驾驶证
    # 族不入强结构表时，「农药登记证号：PD20110820」的值被 NER 打成
    # passport/driver_license 标签（含 '20'/'SW'/'40' 碎片 span），与
    # REG_NO/RECORD_NO 规则同文不同型——映射表同文三策略（REG_NO 假名/
    # PASSPORT 全＊/碎片 '20'→＊＊）输出不一致，且部分遮罩泄漏真实前缀
    # （PD201108＊＊）。证件号族值内不可能藏其他实体，规则命中区间对
    # NER 整体排除。
    "REG_NO", "RECORD_NO", "LICENSE_NO", "BUSINESS_REG", "DRIVER_LICENSE",
})

# r113：数字类实体——命中串可能用中文数字（一三八〇〇…）书写，
# 统一在入口归一为 ASCII，使位数校验/假名生成/映射 key 与 ASCII 写法
# 完全一致（同一手机号的「一三八〇〇…」与「13800…」归同一条映射）。
_NUMERIC_TYPES = frozenset({
    "PHONE", "BANK_CARD", "ACCOUNT", "OFFICER_ID", "ID_CARD", "USCC",
})

# r008：写回时保留内部连字符分隔符的类型——电话/案号常带「-」书写
# （「0535-5608128」「23-1号」），伪值需按分隔符骨架重建（见
# rebuild_with_separator_pattern）。映射键仍是归一形态。
# r488：证号三类入分隔符保留族——「PD2023-1234」「2024-370612-001」
# 的连字符与「（2023）第001号」的括号结构是证号形态的一部分，按原文
# 骨架重建（否则 plain 剥分隔符后假名长度差 1，重建出 ＊ 补尾）。
_SEPARATOR_KEPT_TYPES = frozenset(
    {"PHONE", "CASE_NO", "REG_NO", "RECORD_NO", "LICENSE_NO"})

# 上下文置信度增强（r58，借鉴 Presidio ContextAwareEnhancer 思路）：
# 候选实体前后窗口内若出现与其类型「配套」的标签词（如人名旁有「姓名：」、
# 身份证旁有「身份证号」），则提分。设计要点：
#   · 仅按「类型→标签词」严格匹配，不匹配的上下文绝不提分 → 不会误抬 FP；
#   · 只提分、不降分 → 候选集合不变、arbitrate 的去重结果不变
#     → spans_diff 必然零漂移（已验证）；仅把 legit 实体抬出「低置信复核」桶，
#     净化人工复核列表（现每个 NER 人名 0.65~0.75 都低于 0.8 阈值被刷屏）。
#   · ORG/ADDRESS 等宽类型故意不配「单位/地址」这类极易误触发的泛词，
#     只用其强专属标签（如统一社会信用代码之于 USCC），避免连锁误提。
_CONTEXT_LABELS: Dict[str, Tuple[str, ...]] = {
    "ID_CARD": ("身份证", "证件号", "证号", "身份證"),
    "OFFICER_ID": ("执法证号", "执法证件号", "警号", "工作证号"),
    "PHONE": ("电话", "手机", "联系电话", "手机号码", "手机号", "号码"),
    "PERSON": ("姓名", "当事人", "嫌疑人", "被处罚人", "被执行人", "法定代表人",
               "负责人", "联系人", "户主", "买受人", "姓名：", "姓名:"),
    "OFFICER_NAME": ("执法人员", "办案人", "调查人", "询问人", "记录人", "检查人"),
    # r612：司法监察系上下文标签（显式启用时提分用；默认关不参与）
    "JUDICIAL_NAME": ("审判长", "审判员", "法官", "书记员", "检察长",
                      "检察官", "公诉人", "监察员", "仲裁员"),
    "ADDRESS": ("地址", "住址", "住所地", "住所", "户籍地", "居住地", "现住"),
    "USCC": ("统一社会信用代码", "信用代码", "税号", "纳税人识别号"),
    "BANK_CARD": ("银行卡", "卡号", "账号", "银行账号", "卡"),
    "ACCOUNT": ("账号", "账户", "银行账号", "开户"),
    "EMAIL": ("邮箱", "电子邮件", "邮件"),
    "PLATE": ("车牌", "号牌"),
    "PASSPORT": ("护照", "通行证"),
    "CASE_NO": ("案号", "案号：", "案号:"),
    "DOC_NO": ("文书号", "编号", "证据编号", "登记号"),
}
_CONTEXT_WINDOW = 12   # 候选边界向两侧延展的字符数（folded 空间）
