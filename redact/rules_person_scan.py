# -*- coding: utf-8 -*-
"""人名/职务人名识别族（J-0334 第三批，自 rules.py::match_rules 拆出）。

match_person：_scan_persons 主路径 + J762 跨行补召 + J958 X某
补召 + r944 昵称/称谓 + 括号全名联动 + r486 负责人栏确定性规则。
match_officer：OFFICER_NAME 上下文路 + 手动名单 + JUDICIAL_NAME
（默认关，引擎层据 RE_JUDICIAL_NAME_CTX 抑制 PERSON）。

对 rules_role（_scan_persons/build_loose_pattern）函数级延迟
导入——rules_role 反向依赖门面，模块级导入会在门面初始化中段
触发其部分初始化（rules.py 文件头 r483 注释记载的受控循环）。
"""
from __future__ import annotations

from . import rx as re  # J995：正则超时防护代理（与门面同源）
from typing import Callable, List
from .rules_base import (
    RuleHit,
    _clean,
)
from .rules_person import (
    GIVEN_TAIL,
    _CJK_CHAR_SET,
    _HF_DICT_WORDS,
    _HF_NAME_OK_WORDS,
    _common_words_active,
    is_plausible_person_name,
)
from .dictionary import (
    COMPOUND_SURNAMES,
    JUDICIAL_POSITION_WORDS,
    ORG_SUFFIXES,
    PERSON_FORBIDDEN_CHARS,
    POSITION_WORDS,
    SURNAMES,
)


# r944（J-0332 借鉴项 2，源：Veil detect.py 三条 nick 规则）：
# 昵称/称呼形态——老李/小张、王总/李姐/罗老板/赵先生、老李（李国栋）。
# blind3 实测 PERSON 泄漏 353/630 的样例（小白/老张/刘姐/老周/Kevin/Tony 王）
# 全是**无上下文 cue 的裸形态**，cue 扩充治不了；Veil 同规则在 blind3
# 误伤仅 32 总数，风险可控。守卫：姓表字符类前置（老/小+姓）+ 称谓排除
# 词表（总(!结|计|共|体|额|量|部|行|监|裁|经理|公司) 等复合词）+后界
# 非 CN 断言。不走 is_plausible（「老/小」非姓会被拒），用形态守卫替代。
_NICK_SURNAME_CLS = "[" + "".join(sorted(set("".join(SURNAMES)))) + "]"
# r953：昵称基字扩展——blind3 泄漏「阿凯/阿杰/小葵/小宇/晓燕/燕姐」实证：
# 昵称基字不限于姓表（凯/杰/燕/葵是名字字）。单列名字字类（与姓字取并集
# 用于前缀路与称谓路），停用词挡复词（阿姨/大姐/空姐/小姐姐等）。
_NICK_GIVEN = "凯杰燕宇葵琳东强伟敏静丽红娟磊洋勇超飞鑫波涛宁乐欢喜斌华军明龙宝福贵峰鹏飞薇静娜晶云玲"
# J1113（J-0391）：blind3 泄漏「老疤」（绰号形态，伤疤特征代称）——疤∉
# 姓表亦∉名字字表，老+疤 整体不命中。FP 面核对：疤作普通语素（伤疤/
# 疤痕）均无「老/小/晓/阿」前缀，前缀路不命中。
_NICK_GIVEN += "疤"
_NICK_BASE_CLS = "[" + "".join(sorted(set("".join(SURNAMES) + _NICK_GIVEN))) + "]"
_NICK_TITLE = (
    r"(?:总(?!结|计|共|体|额|量|部|行|监|裁|经理|公司)"
    r"|姐|哥|老板|先生|女士|小姐|行长|董(?!事)|工|律师|经理|医生"
    # r953：主任/总监——李主任/郭主任/吴总监类（姓字+称谓；「班主任」的
    # 「班」是姓字！停用词挡）；律/法官——周律/许律/方法官类（X+律 的
    # 「纪律」复词由停用词挡；X+法官 的「法」非姓字天然不命中）。
    # r955 审计 P2：董 的负向断言收紧——原 董(?!(事长?秘)) 只挡「事秘/
    # 事长秘」，「向董事会」「公司董事会」的「向董/司董」（姓字+董称谓
    # 形态）仍命中（0.55）。董 作为称谓仅指「王董」类董事本人，后跟
    # 「事」必是董事/董事会/董事长机构语，一律不命中。
    r"|主任|总监|律|法官"
    # r964 审计 P1（政采公告「联系方式：高助理」）：助理与先生/女士同类
    # 是称谓——「高助理」姓字+称谓命中本路即人名（黄先生已换、高助理
    # 残留，同字段一换一不换）。预检 jieba「姓字+助理」三字词零命中，
    # 无复词 FP 面。
    r"|助理"
    # J1113（J-0391）：blind3 泄漏「陈护」（夜班陈护交白班赵老师）——
    # 护为护士职业简称（陈护=陈护士，与「周律/许律」同族形态）。FP 面
    # 核对：基字+护 要求基字∈姓表∪名字字——「陪护/护理/维护」的「陪/
    # 护/维」非姓字不命中；「护士长李芳」的「护」前无基字不命中。
    r"|护"
    # J1147（rj1146 fix_residual）：老师——「周老师上周周刊荐股」残留
    # （OFFICER_NAME 键跨文传播）；J1113 同句「赵老师」当时只补了「护」。
    # 基字+老师 要求姓字起头，「老师」单独出现/「班主任」不命中。
    r"|老师)"
)
RE_NICKNAME = re.compile(
    # r953：删后断言 (?![：:])——「HR 小蒋:」类电话转写体说话人名被误杀
    # （blind3 实测泄漏根因）；昵称形态+冒号在中文语境绝大多数是说话人
    # 而非字段标签，误伤面由停用词+金测兜底。
    r"(?:老|小|晓|阿)" + _NICK_BASE_CLS +
    r"|" + _NICK_BASE_CLS + _NICK_TITLE
)
# 括号全名联动：老李（李国栋）/王总（王海东，…）——昵称命中处紧邻
# 括号内的 2-3 字全名按高分 PERSON 登记（互证关系）。
RE_NICK_PAREN = re.compile(
    r"(?:(?:老|小|晓|阿)" + _NICK_BASE_CLS
    + r"|[一-龥]" + _NICK_TITLE + r")[（(]([一-龥]{2,3})[，,）)]"
)
# J1223（J-0441）：动词语境昵称补召——「组长老吴要求」「大伟负责」「老K 负责续期」。
# 既有 r944 昵称路（老/小/晓/阿+中文）未覆盖：大前缀、ASCII 单字母尾（老K）、
# 动词语境后界。盲测 blind3 全语料 3 GT/0 FP。
_RE_NICK_VERB = re.compile(
    r"(老|小|大)([一-龥A-Za-z])"
    r"(?=\s*(?:负责|要求|说|表示|确认|提交|审核|签字|来|去|在|把|将|已|的|：|，|。))"
)
# J1223（J-0441）：电话转写称呼路径——「喂,宋嘉怡女士吗?」「是郭子墨同学吗?」。
# 电话/面试预约强语境，主路径整名漏检时补召。盲测 1 GT/0 FP。
_RE_CALL_NAME = re.compile(
    r"(?:(?<!不)(?<!是)(?<!还)(?<!但)(?<!只)(?<!就)(?<!要)(?<!于)(?<!而)是"
    r"|(?:喂|您好)[，,\s]{0,2})"
    r"([一-龥]{2,4}?)"
    r"(?=(?:同学|女士|先生|老师|医生|经理|总|姐|哥)?[吗？?，,：:])"
)
_NICK_ASCII_OK = frozenset(("K", "A", "B", "C", "D", "E", "M", "W", "Z"))
# J1227（J-0442）：英文称谓名同位语后中文全名——「Dr.Zhao，赵宏图」。
# 英文称谓名已检出，紧邻逗号后的中文全名主路径未识别；盲测 1 GT/0 FP。
_RE_EN_TITLE_CN_APPO = re.compile(
    r"(?:Mr|Mrs|Ms|Dr|Prof|Sir|Miss)\.?\s*[A-Z][a-zA-Z.]{1,20}\s*[，,]\s*"
    r"([一-龥]{2,4})(?=[。，,；;、\s])"
)
# J1231（J-0443）：英文昵称锚定——「we all call him Jun-ge」「known as X」。
# folded 拉丁空格已删（weallcallhimJun-ge），正则适配无空格形态；盲测 1 GT/0 FP。
_RE_EN_NICK_ANCHOR = re.compile(
    r"(?:call(?:s|ed)?(?:him|her)|knownas|goesby)([A-Za-z][A-Za-z-]{1,15})"
)
# J1235（J-0444）：英文别名锚定——「Zhang Haoran, aka Ah Ran」「known as X」。
# folded 拉丁空格已删（akaAhRan / akaWeige），别名取折叠后连续大写起首串；
# 盲测 folded 口径 1 GT/0 FP（Ah Ran；Wei ge/Jay 已由既有路径覆盖）。
_RE_EN_AKA_ALIAS = re.compile(
    r"(?<![A-Za-z])(?:aka|knownas)([A-Z][A-Za-z-]{1,15})"
)
# J1247（J-0447）：全名括注内引号短昵称——「Xu Tianyi (Tianyi, 'Ty', Slack @ty.xu)」。
# folded 保留引号与逗号，须在括号内已有同文人名命中之后出现，防孤立大写词误召。
_RE_EN_QUOTED_NICK = re.compile(
    r"[（(][^）)]{0,24}['\"]([A-Z][A-Za-z-]{1,10})['\"]\s*[,，]"
)
# J1259（J-0450 收敛）：参会名单锚 2~3 位大写人名缩写——
# 「Present: Wang Xiaoling, Mr. Okafor, DJ, Kevin」；通用缩写停用表守卫。
# 注：职务/动词锚（send to ZHW）与 r953 显式产品守卫「缩写名不接」冲突，
# 按不擅改产品决策纪律不落地；宽口径缩写历史 1 GT/9 FP 亦否决。
_RE_ATTENDEE_INITIALS = re.compile(
    r"(?:Present|Attendees?):[^\n]{0,120}?,([A-Z]{2,3})(?=[,.])"
)
# J1263（J-0451）：管道表格行内点号小写 handle——「| ouyang.k |」；
# folded 删拉丁空格后为「|ouyang.k|」，两侧管道符强界 + 技术词停用表。
_RE_PIPE_DOT_HANDLE = re.compile(r"\|([a-z]{2,12}\.[a-z]{1,12})\|")
_J1263_HANDLE_STOP = frozenset((
    "example.com", "localhost.local", "test.user", "api.v1", "app.v1",
    "config.json", "read.me", "setup.py", "requirements.txt",
))
# J1267（J-0452）：点名首字母缩写——「L.Z.」「J.K.」「J.K. Huang」。
# [A-Z]\. 重复 2~3 次。folded 删空格后点号保留，左右界均不可用字母断言：
# 右界「L.Z.inthe」「J.K.Huang」后接大小写均须放行（模式自身遇非点号
# 自然停止）；左界「byJ.K.」「withJ.K.」小写前接须放行，仅排除大写
# 前接防「ABC.D.E.」截尾。与 r953「缩写名不接」守卫不同
# （带点首字母缩写 vs 直接缩写名）。
_RE_DOT_INITIALS = re.compile(
    r"(?<![A-Z])((?:[A-Z]\.){2,3})"
)
_J1267_DOT_INITIALS_STOP = frozenset((
    "a.m.", "p.m.", "u.s.", "u.k.", "e.g.", "i.e.", "etc.", "vs.",
))
# J1271（J-0453）：主语位大写缩写 + 动词——「ZYT has the ACME creds」。
# folded 删空格后为「ZYThasthe」，[A-Z]{2,3} 后须紧跟动词词干；
# 左界仅排除字母防截尾，复用 _EN_ANCHOR_INITIALS_STOP 挡 IT/HR/PR 等
# 技术缩写（「IT has」不召）。预检 _j1270_precheck_v2.py 1 GT/0 FP。
_RE_SUBJECT_INITIALS = re.compile(
    r"(?<![A-Za-z])([A-Z]{2,3})"
    r"(?:has|have|will|sent|sends?|said|told|joined|updated|reviews?|"
    r"approves?|covers?|owns?|holds?|needs|starts|asked|can|could)"
)
# J1279（J-0455）：中文班次词 + 小写缩写 handle——「夜班 zhx」排班表。
# folded 删空格后为「夜班zhx。」；班次词强结构锚 + 小写 token 独立边界，
# 停用表挡常见英文/医疗缩写（am/pm/icu 等）。预检 _j1279_precheck.py 1 GT/0 FP。
_RE_SHIFT_LOWER_HANDLE = re.compile(
    r"(?:夜班|白班|值班|早班|中班|晚班)([a-z]{2,6})(?![A-Za-z0-9])"
)
_J1279_SHIFT_HANDLE_STOP = frozenset((
    "am", "pm", "icu", "ccu", "er", "or", "rn", "dr", "hr", "ct", "mri",
    "ecg", "pcr", "cpr", "iv", "po", "prn", "stat", "opd", "ipd", "ward",
    "ok", "go", "no", "id", "it", "on", "off", "day", "night",
))
# J1295（J-0438 收敛）：英文「名+单字母缩写点」——「Oleg K.」「Liam P.」。
# folded 删拉丁空格后为「OlegK.」；停用表挡 Room B. / Ward 3 / Floor 类楼栋缩写。
# 预检 _j1295_precheck_v5.py 1 GT/0 FP。
_RE_GIVEN_INITIAL_DOT = re.compile(r"((?:[A-Z][a-z]{2,14})[A-Z]\.)")
_J1295_GIVEN_INITIAL_STOP = frozenset((
    "Room", "Floor", "Building", "Suite", "Unit", "Block", "Gate", "Area",
    "Zone", "Class", "Grade", "Type", "Level", "Phase", "Step", "Page",
    "Section", "Table", "Figure", "Appendix", "Exhibit", "Case", "Part",
    "Chapter", "Meeting", "Ward", "Bed", "Test", "Plan", "Tier", "Stage",
    "Group", "Team", "Site", "Bank", "Point",
))
# J1295（J-0438 收敛）：英文介词 + 大写拼音姓——「per Liu.」「to Wang:」。
# folded 无空格（perLiu），候选须在拼音姓表内、右侧为标点或行尾。预检 1 GT/0 FP。
_RE_PREP_PINYIN_SURNAME = re.compile(
    r"(?:by|from|per|to|for|cc|with)([A-Z][a-z]{2,12})(?=[.,;:)）]|$)"
)
# J1295（J-0438 收敛）：中文会话锚 + 大写拼音名——「Redis 那边 Xiaoli 说」。
# 与 J1239 小写 handle 路互为正交（大小写起首不同）。预检 1 GT/0 FP；
# 技术产品/品牌名停用表挡「那边 Redis 说」类误召（实测盲测外风险）。
_RE_CN_ANCHOR_LATIN_NAME = re.compile(
    r"(?:那边|找|由|让|跟|和|问|叫|通知|联系)([A-Z][a-z]{2,12})"
    r"(?=说|表示|认为|负责|确认|来|进|已|会)"
)
_J1295_LATIN_NAME_STOP = frozenset((
    "Redis", "Kafka", "Docker", "Nginx", "Oracle", "Python", "Java", "Slack",
    "Teams", "GitHub", "Jenkins", "Postgres", "Mongo", "Linux", "Windows",
    "Excel", "Word", "Google", "Chrome", "Apple", "Amazon", "Azure",
    "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
    "January", "February", "March", "April", "May", "June", "July", "August",
    "September", "October", "November", "December", "Legal", "Finance", "Admin",
))
# J1299（J-1298 盲测 PERSON 泄漏收敛）：2 字拼音姓 + 介词 / 问答发言人 / 括号昵称。
# folded 删空格致「to Xu in」成「toXuin」——右界无法用空白判定，改用
# 「介词 + 2 字拼音姓 + 标点/句尾/常见后置连接词」且姓须属 2 字表。预检 1 GT/0 FP。
_J1299_TWO_LETTER_SURNAMES = frozenset((
    "Xu", "Li", "Lu", "He", "Hu", "Wu", "Ye", "Yu", "Fu", "Gu", "Ji", "Ke",
    "Mu", "Ni", "Ou", "Pu", "Qi", "Qu", "Ru", "Si", "Su", "Tu", "Xi", "Ya",
))
_RE_PREP_2CHAR_SURNAME = re.compile(
    r"(?:by|from|per|to|for|cc|with)([A-Z][a-z])"
    r"(?=[.,;:)）]|$|(?:in|at|on|of|to|for|with|from|and|or|is|was|will|has|had|as)(?![a-z]))"
)
# 问答发言人标签「? Li:」：问号后紧跟大写 2 字拼音姓 + 冒号。预检 1 GT/0 FP。
_RE_QA_SPEAKER_SURNAME = re.compile(r"[?？]([A-Z][a-z]{1,12}):")
# 括号内「名,'昵称',」：主规则 _RE_EN_QUOTED_NICK 需同括号已有 PERSON 命中，
# 但规则路先于 NER，而「Xu Tianyi (Tianyi,'Ty',…)」的 Tianyi 由 NER 给出，
# 规则路无锚；改以「括号首词 Title-case + 逗号 + 引号短昵称 + 逗号」结构锚。
# 预检 1 GT/0 FP。
_RE_PAREN_NICK_NAME = re.compile(
    r"[（(]([A-Z][a-z]{2,14}),['\"]([A-Z][A-Za-z-]{1,10})['\"][,，]"
)
# J1309（J-0457）：行尾英文签名小写 handle——句末标点 + 破折号 + 小写 token
# 到文末（「… on Wednesday. - lchen」folded 成「…Wednesday.-lchen」）。
# folded 已删空格，破折号保留；停用表挡常见英文词/签名词，预检 1 GT/0 FP。
_RE_SIG_TAIL_HANDLE = re.compile(r"[.!?][-–—]([a-z][a-z0-9._-]{2,15})\s*$")
_J1309_SIG_HANDLE_STOP = frozenset((
    "the", "and", "for", "not", "but", "you", "all", "any", "can", "had",
    "her", "was", "one", "our", "out", "day", "get", "has", "him", "his",
    "how", "man", "new", "now", "old", "see", "two", "way", "who", "boy",
    "did", "its", "let", "put", "say", "she", "too", "use", "etc", "via",
    "yes", "end", "fin", "nil", "none", "null", "thanks", "thank",
    "regards", "best", "cheers", "sent", "from", "with", "this", "that",
    "they", "them", "then", "than", "there", "their", "will", "would",
    "could", "should", "about", "above", "after", "again", "against",
    "because", "before", "being", "below", "between", "both", "during",
    "each", "few", "more", "most", "other", "some", "such", "only", "own",
    "same", "very", "just", "into", "over", "under",
))
_EN_ANCHOR_INITIALS_STOP = frozenset((
    "MRN", "DRG", "ID", "HR", "IT", "R2", "SLA", "API", "KPI", "CEO", "CFO",
    "COO", "CTO", "VP", "PM", "QA", "PR", "HRBP", "OR", "ER", "ICU", "CCU",
    "OB", "RN", "LTD", "INC", "LLC", "GMBH", "USA", "UK", "CN", "EU", "OK",
    "HI", "AH", "OH", "YO", "AY", "THE", "AND", "FOR", "NOT", "ALL", "ONE",
))
# J1239（J-0445）：中文会话语境拼音/英文用户名强锚——「由 qiangzi 在…压测」
# 「zhangyi 先加条临时 WAF 规则」。folded 拉丁空格已删，须前后ASCII边界独立、
# 一侧为中文动词/介词强锚；技术词/通用词入停用表挡「job/svc/nginx/token」类。
_RE_CN_ANCHORED_HANDLE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([a-z][a-z0-9]{2,13})(?![A-Za-z0-9_.\-])"
)
_RE_HANDLE_RIGHT = re.compile(
    r"^(?:说|负责|先|在|已|把|给|将|与|和|来|去|提交|确认|压测|加条|完成"
    r"|建议|认为|表示|反馈|提到|跟进)"
)
_RE_HANDLE_LEFT = re.compile(r"(?:由|让|找|联系|通知|问|交给|抄送|@)$")
# 中文式英文姓名「姓+名」首词拼音姓表（J1239 预检口径）
_J1239_PINYIN_SURNAMES = frozenset((
    "Liu", "Tang", "Xu", "Li", "Zhou", "Chen", "Wang", "Zhang", "Zhao", "Qian",
    "Xiao", "Sun", "Wu", "Zheng", "Huang", "Lin", "Yang", "Gao", "Ouyang", "Gu",
    "Fang", "Cheng", "Mei", "Dong", "He", "Guo", "Luo", "Liang", "Song", "Xie",
    "Han", "Feng", "Yu", "Cao", "Deng", "Peng", "Zeng", "Tian", "Pan", "Yuan",
    "Cai", "Jiang", "Du", "Ye", "Su", "Wei", "Lu", "Ding", "Ren", "Shen", "Yao",
    "Fu", "Zhong", "Cui", "Tan", "Liao", "Fan", "Jin", "Shi", "Qiao", "Xia",
    "Qiu", "Hou", "Zou", "Xiong", "Meng", "Qin", "Bai", "Yan", "Lao", "Kong",
))
_J1239_EN_HANDLE_STOP = frozenset((
    "job", "svc", "api", "app", "log", "ops", "dev", "test", "stg", "prod",
    "sql", "yaml", "json", "info", "warn", "error", "sync", "task", "data",
    "file", "path", "port", "host", "user", "admin", "undo", "offer", "nginx",
    "curl", "client", "billing", "token", "log4j", "redis", "docker", "java",
    "config", "queue", "cache", "build", "deploy", "patch", "issue", "ticket",
))
# r945：昵称专属停用词——「老/小+姓字」恰为固定词的枚举（jieba 全姓表
# 碰撞扫描 + 手工复核）。r944 的 lookbehind 方案（前不能是任何汉字）
# 被「叫老张/说老张/给小白」类真实语境打脸——人名昵称前恰恰常有引导
# 动词，与复词形态完全同形无法用 lookbehind 区分；改为去前缀守卫、
# 全量枚举固定词（「老虎/老家/老总」类虎/家/总非姓字天然不命中）。
_NICK_STOPWORDS = frozenset({
    # 时间/量词/动词类
    "小时", "小于", "小解", "小费",
    # 固定搭配（r944 fuzz 实证）
    "小康",
    # r959 审计 P1（新闻语料）：「党工委书记盛秋平」的「党工」——党∈姓字
    # +称谓「工」（工程师简称）命中昵称路 0.55，产物「党工委→周静」。
    # 党工作真实昵称的概率趋近于零，机构语碎片入挡。
    "党工",
    # r964 审计 P2（报纸导航语料）：「全总」=中华全国总工会简称，全∈姓字
    # +称谓「总」命中昵称路，产物「全总→金艳/褚宇」。全总作真实昵称
    # （姓全者自称「全总」）概率趋近于零，机构简称入挡。
    "全总",
    # r016 固有断言语料（陈年老荣——非人名 3 字不误脱）
    "老荣",
    # 地理/器物类
    "小路", "小车", "小门", "小池", "小井", "小河", "小桥", "小岛",
    # 生物类
    "小米", "小麦", "小曲", "小熊", "小牛", "小虾", "小鹅", "小燕",
    # 称谓/人物类转义
    "小苏", "小汤", "小温", "小童", "小包", "小商", "小孔", "小季",
    "小宫", "小房", "小景", "小毛", "小苗", "小范", "小董", "小项",
    "小陆", "小金", "小叶", "小史", "小伍", "小付", "小黎",
    # 老系固定词
    "老百姓", "老于", "老林", "老农", "老白",
    # J1223 审计 fuzz：否定 fuzz 600 轮零人名误报（FP=4）——「老+实」
    # 被 _RE_NICK_VERB 动词语境路径误召（「性格单纯老实，计划周全」
    # 的「老实，」命中「老+实」+「计划」），固定词入挡。
    "老实",
    # r953：阿/晓/主任/总监扩展后的复词守卫
    "阿姨", "阿婆", "晓得", "大姐", "二姐", "三姐", "小姨",
    "空姐", "小姐姐", "班主任", "科主任", "财务总监",
    "销售总监", "运营总监", "技术总监", "艺术总监",
    # r953：X+律 复词（「纪」是姓字，「纪律」会被当「纪+律」人名）
    "纪律",
})


# 执法人员姓名：上下文关键词/职务词后紧跟的人名。
# r943（J-0332）：词表跨域扩充后必须长词优先排序——「书记员」「申请人」
# 「主治医师」类短前缀词若排在「书记」「申请执行人」等前面，Python 字面
# 交替取首个命中会吃掉长词头部（「书记员张三」→「书记」+「员张三」）。
RE_OFFICER_NAME_CTX = re.compile(
    r"(?:" + "|".join(sorted(POSITION_WORDS, key=len, reverse=True)) + r")"
    r"[\x00\s:：]*"
    r"([一-龥]{2,4})"
)


# r612：司法监察系称谓后人名（与行政执法系同构）。默认不启用；
# 引擎候选层在 JUDICIAL_NAME 关闭时**仍用本正则**抑制 PERSON 误脱。
RE_JUDICIAL_NAME_CTX = re.compile(
    r"(?:" + "|".join(sorted(JUDICIAL_POSITION_WORDS, key=len, reverse=True)) + r")"
    r"[\x00\s:：]*"
    # r612：懒惰 2-4 字——首版贪婪把「审判长张伟宣布」吞成「张伟宣布」，
    # is_plausible 拒→区间空→抑制失效（实测）。职务标签本身是强信号，
    # 与 _RESPONSIBLE_TITLE 同口径优先取短名；显式启用侧由
    # _judicial_name_at 按 is_plausible 在 2~4 字内取最长合法值。
    r"([一-龥]{2,4}?)"
)


# r486 审计 P1：负责人/法定代表人栏人名确定性规则——NER 对「法定代表人:
# 某某」的短人名识别不稳定（r486 实测 4/30 处漏替：罕见姓+2 字名、表格
# 单元格短名），同批其余同格式均已替换，形成「假信用代码+真人名」错配行。
# 与 OFFICER_NAME_CTX 同构（标签+冒号+人名），按 PERSON 高分命中。
_RESPONSIBLE_TITLE = (
    r"法定代表人姓名|法定代表人|主要负责人|负责人|经营者|"
    r"业主|投资人|执行董事|监事"
)
RE_RESPONSIBLE_CTX = re.compile(
    r"(?:" + _RESPONSIBLE_TITLE + r")"
    r"[\x00\s:：]*"
    r"([一-龥]{2,4})(?![一-龥])"
)

# r954 审计 P2：负责人/经营者类标签后可接证件与材料词（行文语态
# 「经营者身份证照片」），不是人名栏。只收与真实人名无冲突的词。
# r955 审计 P2（章程类语料实测）：「监事主持」「监事召集」类——标签
# 「监事」后跟动词/公文词（0.92），一并入表。
_RESPONSIBLE_VALUE_DENY = frozenset({
    "身份证", "护照", "驾驶证", "行驶证", "许可证", "执照",
    "号码", "照片", "证件", "信息", "电话", "住址", "地址",
    "签字", "签章", "盖章", "意见", "姓名", "名称",
    "主持", "召集", "出席", "列明", "载明", "明确", "切实",
    "延期", "提名", "选举", "报告", "书面", "现金", "职务",
    "人数", "组成", "通过", "批准", "审议", "披露",
    # J1136（J-0360）：广义标签路实测 FP（金测段 4031「法官⏎称谓」——
    # changelog 行文「主任/总监/律/法官⏎称谓（李主任…）」，标签=法官
    # 值=称谓）。称谓是术语非人名，入 deny。
    "称谓",
})


# r612：司法监察系门控——长词优先（书记员先于书记，避免司法词被行政词抢）。
_GATE_JUDICIAL = re.compile("|".join(
    re.escape(w) for w in sorted(JUDICIAL_POSITION_WORDS, key=len, reverse=True)))


# J1136（J-0360，Presidio LemmaContextAwareEnhancer 借鉴）：context 加分制
# 替代 cue 硬门的**降档半边**——已知 cue（POSITION_WORDS→OFFICER_NAME
# 0.95、_RESPONSIBLE_TITLE→PERSON 0.92）保持原路；**未知**角色后缀标签
# （X人/X员/X长/X师/X律/X官/X警/X生/X导/X委/X监）+显式分隔符
# （：/空白/折叠哨兵；零分隔的紧邻形态属已知 cue 路领地，泛化标签
# 不接——「小红生了个娃」类跨词误连由此拒绝）→ PERSON 0.70 降档层。
# 价值：「无 cue 但形态强」的标签栏位真名（r486 实测 is_plausible 字级
# 守卫拒掉的罕见姓/短名：王醒/綦晓亮类，主路 0.58 拒、本路 0.70 接）。
# 守卫在 r486 负责人路轻守卫（deny/common/HF/ORG 后缀延伸）之上加
# **禁用字**检查（泛化标签语境弱于固定标签，了/的/年类禁用字值一律拒）。
# 验收线：blind3 误伤 ≤+3、噪声 ≥96%。
_POSITION_WORDS_SET = frozenset(POSITION_WORDS)
_RESPONSIBLE_TITLE_SET = frozenset(_RESPONSIBLE_TITLE.split("|"))
_COMPOUND_SURNAMES_SCAN = frozenset(COMPOUND_SURNAMES)
_SURNAME_FROZEN_SCAN = frozenset("".join(SURNAMES))
_RE_GENERIC_ROLE_LABEL = re.compile(
    r"([一-龥]{1,4}(?:人|员|长|师|律|官|警|生|导|委|监))"
    r"[\x00\s:：]+"
    r"([一-龥]{2,4})(?![一-龥])"
)


# J1143（J-0401，maskit zh_names 反例词表同型）：PERSON 反例词——形态上
# 像人名（姓氏字开头/称谓/时间词）但语义上绝不是人名的值。来源：
# blind3 误伤 26 条 PERSON 明细（eval/_j1143_blind3_fp.json）+ maskit
# 生产实测反例表精简版（其 ZH_NOT_NAMES 全表 138 词经真机验证，取无
# 争议子集）。整词命中即拒；另含前缀规则（span 是某更长反例词的前缀，
# 「模型把张开的括号标成张开」同型切片）。
PERSON_NOT_NAMES = frozenset({
    # 称谓（maskit ZH_TITLES）：称谓是「前一个词是人名」的证据，
    # 其本身不是人名值。
    "先生", "女士", "小姐", "老师", "同志", "经理", "总监", "主任",
    "师傅", "医生", "律师", "教授", "博士", "会计",
    # 排班/时间（blind3 实测：周一前/周四前/周例）
    "周一", "周二", "周三", "周四", "周五", "周六", "周日", "周天",
    "周一前", "周二前", "周三前", "周四前", "周五前", "周六前", "周日",
    "周例", "周报", "本周", "下周", "上周", "月初", "月底", "月中",
    # maskit ZH_NOT_NAMES 无争议子集（生产验证）
    "张开", "张贴", "张力", "高度", "高效", "高级", "高速", "高亮",
    "高手", "高兴", "高压", "高温", "王国", "王者", "王牌", "黄河",
    "黄色", "黄金", "方法", "方向", "方式", "方案", "方便", "方面",
    "方程", "程序", "程度", "温度", "白色", "金额", "金融", "金牌",
    "江湖", "石头", "马上", "周期", "周末", "周围", "周边", "文件",
    "文本", "文档", "文字", "文章", "文化", "余额", "安全", "安装",
    "安排", "安心", "钱包", "叶子", "毛病", "万一", "雷达", "宋体",
    "常量", "常用", "常见", "向量", "向上", "全部", "全局", "全面",
    "史上", "易用", "时间", "时候", "明天", "明确", "明白", "任何",
    "任务", "任意", "华为", "管理", "简单", "简介", "范围", "许多",
    "许可", "包括", "包含", "关于", "关系", "关闭", "连接", "成功",
    "成为", "应用", "应该", "单位", "单元", "单独", "司机", "车辆",
    "车子", "路径", "路由", "林业", "龙头", "柏林", "米饭", "宁可",
    "老板", "老婆", "老公", "老家", "小时", "小心", "小说", "小孩",
    "小组", "句号", "史前", "温暖", "康复",
    # 地名/机构简称（blind3 实测：卫健委 NER 误标 PERSON 后 known 传播）
    "中国", "北京", "上海", "广东", "深圳", "杭州", "江苏", "浙江",
    "卫健委",
    # J1283（J1282 噪声残留根治）：个体户字号后缀「商行」——「…延平区
    # 单遵责百货商行、王秀兰」被切出 PERSON（规则路「商」姓+「行」名 0.7），
    # 纯机构后缀词不是人名。
    "商行",
    # 对话/礼貌用语（blind3 实测：你好 rule+known 双命中）
    "你好", "您好",
    # 跨词切片实测值（J1143）：bigram 守卫因真名右邻成词面过大
    # （兰先谈到案——「谈到」成词）撤除后，改以整词表承接这批切片。
    "管行", "严禁外", "文延迟", "师上", "小程",
})

# 药名词素（blind3 实测：罗培南/司匹林/古霉素——含词素即非人名）。
_DRUG_MORPHS = ("霉素", "培南", "司匹林", "沙星", "他汀")

# 英文称呼/角色连写形（blind3 实测 5 条）：MsGao（称谓连写头）、
# MorningMs（称谓连写尾）、CustomerZhao（角色前缀）。**不带点形**：
# 「Ms.Lin/Dr.Zhao」点缩写形与真名引用同形不可分（J1143 实测 Dr.Zhao
# 是 GT 人选、Ms.Lin 是误伤——形式无法区分，保守不拒，维持基线行为）；
# 带空格规范形态（Ms. Gao）由称谓 cue 路处理。头部形必须吃满整串。
_EN_PERSON_FP_HEAD_RE = re.compile(
    r"^(?i:(?:ms|mr|mrs|miss|dr))[A-Z][A-Za-z]*$"
    r"|^(?i:customer)[A-Za-z]*$")


def _en_person_fp(text: str) -> bool:
    if _EN_PERSON_FP_HEAD_RE.fullmatch(text):
        return True
    # 称谓连写尾（MorningMs）：末尾 ms/mr 且含≥2 个大写（CamelCase 复合），
    # 排除 Williams 类单大写真姓。
    if text.lower().endswith(("ms", "mr")) and len(text) >= 5 \
            and sum(c.isupper() for c in text) >= 2:
        return True
    return False


# 尾双字拒收集：只收对话词（J1143 实测——职务/称谓尾进尾规则会误杀
# 李主任/孙医生/林女士类合法人选引用，致 blind3 泄漏 +37）。
_PERSON_TAIL_REJECT = frozenset({"你好", "您好"})


def person_not_name_reject(text: str, folded: str, start: int, end: int,
                           low_score: bool) -> bool:
    """J1143（J-0401）：PERSON 候选反例守卫，返回 True=拒。

    判据（maskit zh_names 反例词表同型）：
      1. 反例词表整词/前缀命中——任何分数都拒（这些值语义上不是人名）；
      2. 尾双字对话词（王你好类拼切）——3 字候选尾 2 字 ∈ 对话词集即拒；
      3. 药名词素（霉素/培南/司匹林类）——含词素即拒；
      4. 英文称呼连写形（MsGao/MorningMs/CustomerZhao，无空格连写）。
    大分箱（low_score）参数保留：跨界二元组守卫曾挂此档后撤除（真名右邻
    成词面过大——「兰先谈到案」的「谈到」成词即误杀，J1143 实测），
    由反例表整词承接同批切片值。
    真名保护：反例表收词原则是「语义上绝不是人名」；r955 名部豁免
    （建国/卫生类可作名部的 HF 词）由 R970 静态表口径保持不变。
    """
    if not text:
        return False
    if text.isascii():
        return _en_person_fp(text)
    if text in PERSON_NOT_NAMES:
        return True
    if any(w.startswith(text) and w != text for w in PERSON_NOT_NAMES):
        return True
    # 尾双字反例（blind3 实测：王你好→拆分后「你好」）：3 字候选的尾 2 字
    # 是对话词、头 1 字是姓氏拼切——整串即拒。**只收对话词**：职务/称谓尾
    # （李主任/孙医生/林女士）是合法人选引用，不拒（J1143 实测 37 条泄漏
    # 的教训——称谓/职务尾进尾规则会把正确检测整类杀掉）。
    if len(text) == 3 and text[1:] in _PERSON_TAIL_REJECT:
        return True
    if any(m in text for m in _DRUG_MORPHS):
        return True
    return False


def match_person(folded: str, cfg, enabled, hits: List[RuleHit]) -> None:
    """人名族（原 match_rules 人名段）。"""
    from .rules_role import _scan_persons  # 延迟：rules_role 反向依赖门面
    # --- 人名（形态 + 姓氏）
    if "PERSON" in enabled:
        # 机构区间整段已被 ORG 覆盖脱敏，其内部的人名片段（如「党山东」出自
        # 「中国共产党山东省委员会」）不再单独识别，避免把机构名误切成人名。
        org_ranges = [(h.start, h.end) for h in hits if h.type == "ORG"]
        # r307 / Z-0040：地址区间内的人名片段同样不该单独识别——
        # 「北京市朝阳区建国路五号」的 ADDRESS 覆盖整串，其内部
        # 「阳区建」「路五」会被误切成 PERSON。ORG 已如此处理，地址同理。
        addr_ranges = [(h.start, h.end) for h in hits if h.type == "ADDRESS"]
        hits.extend(_scan_persons(folded, exclude=org_ranges + addr_ranges,
                                 blacklist=getattr(cfg, "blacklist", ())))
        # J762（网络语料逐字换行人名补召）：表格窄列/签名栏把人名逐字
        # 换行（「王\n某\n银秘书臧\n某\n运」），FoldedText 把换行当硬边界
        # （r016 防误连决策），人名整串不识别，产物原文保留、审计
        # normalize_for_key 去空白后拼回成键报真残留（J760 batch-04
        # 「王某银」实证，单上下文可识别、全文件因换行漏识别）。与
        # r623 案号/r632 机构名同范式：仅在 folded 含换行时构造去换行
        # 视图跑同一路 _scan_persons，只登记「原文区间含换行」且去换行
        # 后 ≥3 字的新候选——2 字跨行误连面过大（换行点落在两个人名
        # 之间时姓+单字即可拼出假名），r016 风险不破；去换行后 ≥3 字
        # 与连续形态的主路径行为对齐（王某银 3 字可识别、王某 2 字豁免）。
        # 无换行文本零行为变化、零性能开销。
        # J761 压测相（AB/BA 实测）：无门控时去换行视图全量跑
        # _scan_persons 使规则吞吐 18-19→8-8.6 KB/s（-55%，跌破 12 阈值）——
        # 段落换行文档（perf 语料即此类）白付一次全量人名扫描。实测漏脱
        # 唯一来源是窄列表格的逐字/逐二字换行（行长 ≤2），故加短行门控：
        # 仅存在 ≤2 字短行时才构造视图补召，段落换行文档零开销、表格
        # 文档才付成本。段落换行切断的人名（长行）不在门控内——九轮噪声
        # 抽样零案例，若后续审计报出再扩门控。
        if "\n" in folded and any(
                0 < len(_ln) <= 2 for _ln in folded.split("\n")):
            _p_chars, _p_pos = [], []
            for _i, _ch in enumerate(folded):
                if _ch in "\r\n":
                    continue
                _p_chars.append(_ch)
                _p_pos.append(_i)
            _p_norm = "".join(_p_chars)
            # ORG/ADDRESS 排除区间换算到去换行视图坐标（视图下标 =
            # 该位置前的非换行字符数；r632 补召的机构命中自身含换行，
            # 同样按非换行字符数折算）。
            _p_view_exclude = []
            for _cs, _ce in org_ranges + addr_ranges:
                _vcs = 0
                for _ch in folded[:_cs]:
                    if _ch not in "\r\n":
                        _vcs += 1
                _vce = _vcs
                for _ch in folded[_cs:_ce]:
                    if _ch not in "\r\n":
                        _vce += 1
                _p_view_exclude.append((_vcs, _vce))
            for _h in _scan_persons(_p_norm, exclude=_p_view_exclude,
                                    blacklist=getattr(cfg, "blacklist", ())):
                if _h.type != "PERSON":
                    continue  # 外族地名路产 ORG，不归本补召
                _s, _e = _p_pos[_h.start], _p_pos[_h.end - 1] + 1
                if sum(1 for _ch in folded[_s:_e] if _ch not in "\r\n") < 3:
                    continue  # 去换行后 2 字：跨行误连风险高，不补召
                if "\n" not in folded[_s:_e]:
                    continue  # 普通形态已由主路径覆盖
                if any(h.start < _e and h.end > _s for h in hits):
                    continue  # 与既有候选重叠，不重复登记
                hits.append(RuleHit("PERSON", _s, _e, folded[_s:_e], _h.score))
        # J958（J-0343，噪声 rj957 实证）：段落换行切断的「X某」形态
        # 补召——J762 短行门控外的长行切断场景（「司\n某」5 处全漏：
        # 金融执法文书匿名形态「司某/王某」被排版换行拆开，fold 保留
        # CJK 间换行、RE_PERSON 字符类不含换行检测层不接，与 r632 ORG
        # 同构）。误连守卫：第二字锚定「某」——司法匿名化强模式
        # （X某/X某X），非「某」结尾的 2 字跨行不补（r016 风险不破）。
        # 性能：正则级扫描（不做全量 _scan_persons 去换行视图，J761
        # 实测 -55% 教训），仅 folded 含换行时执行，无换行零开销。
        # 分数对齐主路 2 字人名 0.60；与既有候选重叠让位。
        if "\n" in folded:
            for _m in re.finditer(r"([一-龥])\r?\n(某)", folded):
                _s, _e = _m.start(), _m.end()
                if any(h.start < _e and h.end > _s for h in hits):
                    continue  # 与既有候选重叠，不重复登记（r959 审计：
                    # 幂等防御——删后重复候选被 engine 仲裁消解，行为层
                    # 不可区分；保留为性能优化少生成候选）
                hits.append(RuleHit("PERSON", _s, _e,
                                    folded[_s:_e], 0.60))
                # r959 审计记档：常用词守卫（去换行后 in _common_words_active）
                # 已删——X某 2 字形态在常用词表中为零（守卫条件永假死代码）；
                # 「某」字尾组合不产生常用词（某些/某天为某开头），r016 误连
                # 面由「某」锚本身约束。
        # r944（J-0332 借鉴项 2）：昵称/称呼形态（老李/小张/王总/李姐）。
        # 与 ORG/ADDRESS 区间重叠让位（公司名内「X总」形态不当地址人名）。
        # 分数双轨：老/小分支 0.6（压主路径跨词误抓「李今天」），称谓分支
        # 0.55（低于主路径 0.58——「王立章同志」的「章同志」截断让位整名，
        # r452 实测；无主路径候选时「李姐/王总」照常命中）。
        # 常用词守卫（r486 同款）：「小康社会」的「小康」类固定词不抓
        # （fuzz 600 轮 FP=14 全为此类）。
        for m in RE_NICKNAME.finditer(folded):
            s, e = m.start(), m.end()
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            nick = folded[s:e]
            if nick in _NICK_STOPWORDS:
                continue
            # J1325（J-0461）：主路 PERSON 首字重叠让位——昵称候选首字
            # 落在同文主路人名候选区间内即跨词切片（「王秀兰女士」的
            # 「兰女士」：兰∈王秀兰），不是昵称。r452「章同志」截断让位
            # 整名的形式化；主路无候选时昵称照常命中（李姐/王总类）。
            if any(h.type == "PERSON" and h.start <= s < h.end for h in hits):
                continue
            # J-0352（共享池）：称谓分支首字虚词拒——伪名「宁海和」末字
            # 「和」（连词）+ 明文「工程大学」首字「工」（工∈称谓表）拼出
            # 「和工」命中 X称谓 形态（源中无此串，二次脱敏假阳性）。
            # 真昵称「张工/李总/王助理」首字是姓氏，不受影响。
            from .rules_person import _PERSON_LEAD_FUNC_CHARS
            if nick[0] in _PERSON_LEAD_FUNC_CHARS:
                continue
            # r953：前 2 字常用词检查只对前缀形态（老/小/晓/阿+X）生效——
            # 称谓分支「方法官」（方+法官）的前缀「方法」是高频词但整体是
            # 真人名形态，前缀检查会误杀（blind3 legal 域实证）。
            if nick in _common_words_active() or (
                    nick[0] in "老小晓阿" and nick[:2] in _common_words_active()):
                continue
            # r955 审计 P2（章程类语料实测）：左界守卫——「审计总计」的
            # 「计总」（计∈姓+总称谓）、「提高工作效率」的「高工」（高+
            # 工称谓）、「涂料施工」的「施工」：候选首字与前一字构成高频
            # 词（审计/提高/施工本身）即跨词切片，不是称谓昵称。
            if s > 0:
                _left_bi = folded[s - 1] + nick[0]
                if _left_bi not in _HF_NAME_OK_WORDS and (
                        _left_bi in _HF_DICT_WORDS
                        or _left_bi in _common_words_active()):
                    continue
            # r955 补：候选整体即高频词（「涂料工程施工」的「施工」——
            # 施∈姓+工称谓，词首起点左界守卫够不到）。
            if nick in _HF_DICT_WORDS and nick not in _HF_NAME_OK_WORDS:
                continue
            # J1325（J-0461）：右扩高频词守卫——候选与右邻 2 字构成高频
            # 词典词即跨词切片（「阿司匹林肠溶片」切出「阿司」：阿∈前缀
            # 昵称表、司∈姓），与左界守卫对称。真人名右邻接词不成 4 字
            # 词典词，零漏脱代价。
            if e + 2 <= len(folded) and folded[s:e + 2] in _HF_DICT_WORDS \
                    and folded[s:e + 2] not in _HF_NAME_OK_WORDS:
                continue
            score = 0.60 if nick[0] in "老小" else 0.55
            hits.append(RuleHit("PERSON", s, e, nick, score))
        # J1223（J-0441）：动词语境昵称补召——「组长老吴要求」「大伟负责」
        # 「老K 负责续期」。既有 r944 昵称路（老/小/晓/阿+中文）未覆盖
        # 大前缀、ASCII 单字母尾（老K）、动词语境后界；本路在既有
        # RE_NICKNAME 之后做窄口径补召，与 ORG/ADDRESS 让位、常用词守卫
        # 同口径。盲测 blind3 全语料 3 GT/0 FP。
        for m in _RE_NICK_VERB.finditer(folded):
            s, e = m.start(), m.end()
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            nick = folded[s:e]
            if nick in _NICK_STOPWORDS:
                continue
            if nick in _common_words_active():
                continue
            # 单字尾守卫：中文尾须为姓表或名字字；ASCII 尾须为老K 类强符号
            tail = nick[1:]
            if tail.isascii():
                if not (nick[0] == "老" and tail in _NICK_ASCII_OK):
                    continue
            elif tail not in SURNAMES and tail not in GIVEN_TAIL:
                continue
            hits.append(RuleHit("PERSON", s, e, nick, 0.60))
        # J1223（J-0441）：电话转写称呼路径——「喂,宋嘉怡女士吗?」「是郭子墨同学吗?」。
        # 电话/面试预约强语境，主路径整名漏检时补召；与 ORG/ADDRESS 让位、
        # 既有候选重叠让位。盲测 1 GT/0 FP。
        from .rules_patterns import _org_guard_words as _j1223_guard_words
        from .rules_role import _role_anchored_name_ok as _j1223_role_ok
        _j1223_guard = _j1223_guard_words()
        for m in _RE_CALL_NAME.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            name = folded[s:e]
            if name in _j1223_guard or not _j1223_role_ok(name, False):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue  # 既有候选覆盖，不重复登记
            hits.append(RuleHit("PERSON", s, e, name, 0.70))
        # J1227（J-0442）：英文称谓名同位语后中文全名——「Dr.Zhao，赵宏图」。
        # 英文称谓名已检出、逗号后中文全名主路径未识别；盲测 1 GT/0 FP。
        for m in _RE_EN_TITLE_CN_APPO.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            name = folded[s:e]
            if name in _j1223_guard or not _j1223_role_ok(name, False):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue  # 既有候选覆盖，不重复登记
            hits.append(RuleHit("PERSON", s, e, name, 0.70))
        # J1231（J-0443）：英文昵称锚定——「we all call him Jun-ge」。
        # 守卫：内部大写并串（LaoZhang）拒、无连字符且长度<4 拒（挡 Lao）。
        for m in _RE_EN_NICK_ANCHOR.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            nick = folded[s:e]
            if re.search(r"[a-z][A-Z]", nick):
                continue  # LaoZhang 类两词并串拒
            if "-" not in nick and len(nick) < 4:
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue  # 既有候选覆盖，不重复登记
            hits.append(RuleHit("PERSON", s, e, nick, 0.70))
        # J1235（J-0444）：英文别名锚定——「Zhang Haoran, aka Ah Ran」。
        # folded 拉丁空格已删，别名取连续大写起首串；ORG/ADDRESS 让位、
        # 既有候选重叠让位。盲测 folded 口径 1 GT/0 FP。
        for m in _RE_EN_AKA_ALIAS.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            alias = folded[s:e]
            if any(h.start < e and h.end > s for h in hits):
                continue  # 既有候选覆盖，不重复登记
            hits.append(RuleHit("PERSON", s, e, alias, 0.70))
        # J1239（J-0445）：中文会话语境拼音/英文用户名强锚。
        # folded 口径 2 GT/0 FP；技术词/通用词与既有候选重叠均让位。
        for m in _RE_CN_ANCHORED_HANDLE.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            handle = folded[s:e]
            if handle in _J1239_EN_HANDLE_STOP:
                continue
            if not (_RE_HANDLE_RIGHT.match(folded[e:e + 6])
                    or _RE_HANDLE_LEFT.search(folded[max(0, s - 6):s])):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue  # 既有候选覆盖，不重复登记
            hits.append(RuleHit("PERSON", s, e, handle, 0.68))
        # J1247（J-0447）：全名括注内引号短昵称——「(Tianyi,'Ty',Slack @ty.xu)」。
        # 须括号内已有同文 PERSON 命中作共指锚；ORG/ADDRESS 让位、既有候选重叠让位。
        for m in _RE_EN_QUOTED_NICK.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if not any(h.type == "PERSON" and m.start() < h.start < s
                       for h in hits):
                continue  # 无同文人名共指锚，拒
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, folded[s:e], 0.70))
        # J1259（J-0450 收敛）：参会名单锚 2~3 位大写缩写（预检 1 GT/0 FP）。
        # 职务/动词锚与 r953「缩写名不接」产品守卫冲突，不落地。
        # ORG/ADDRESS 让位、既有候选重叠让位。
        for m in _RE_ATTENDEE_INITIALS.finditer(folded):
            s, e = m.start(1), m.end(1)
            _ini = folded[s:e]
            if _ini in _EN_ANCHOR_INITIALS_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _ini, 0.68))
        # J1263（J-0451）：管道表格行点号小写 handle（预检 2 GT/0 FP）。
        for m in _RE_PIPE_DOT_HANDLE.finditer(folded):
            s, e = m.start(1), m.end(1)
            _handle = folded[s:e]
            if _handle in _J1263_HANDLE_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _handle, 0.68))
        # J1267（J-0452）：点名首字母缩写（预检 3 GT/0 FP）。
        for m in _RE_DOT_INITIALS.finditer(folded):
            s, e = m.start(1), m.end(1)
            _ini = folded[s:e]
            if _ini.lower() in _J1267_DOT_INITIALS_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _ini, 0.68))
        # J1271（J-0453）：主语位大写缩写 + 动词（预检 1 GT/0 FP）。
        for m in _RE_SUBJECT_INITIALS.finditer(folded):
            s, e = m.start(1), m.end(1)
            _ini = folded[s:e]
            if _ini in _EN_ANCHOR_INITIALS_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _ini, 0.66))
        # J1279（J-0455）：中文班次词 + 小写缩写 handle（预检 1 GT/0 FP）。
        for m in _RE_SHIFT_LOWER_HANDLE.finditer(folded):
            s, e = m.start(1), m.end(1)
            _handle = folded[s:e]
            if _handle in _J1279_SHIFT_HANDLE_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _handle, 0.68))
        # J1295（J-0438 收敛）：名+单字母缩写点「Oleg K.」（预检 1 GT/0 FP）。
        for m in _RE_GIVEN_INITIAL_DOT.finditer(folded):
            s, e = m.start(1), m.end(1)
            _val = folded[s:e]
            _head = _val[:len(_val) - 2]
            if _head in _J1295_GIVEN_INITIAL_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _val, 0.68))
        # J1295（J-0438 收敛）：介词 + 大写拼音姓「per Liu.」（预检 1 GT/0 FP）。
        for m in _RE_PREP_PINYIN_SURNAME.finditer(folded):
            s, e = m.start(1), m.end(1)
            _sur = folded[s:e]
            if _sur not in _J1239_PINYIN_SURNAMES:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _sur, 0.68))
        # J1295（J-0438 收敛）：中文锚 + 大写拼音名「那边 Xiaoli 说」（预检 1 GT/0 FP）。
        for m in _RE_CN_ANCHOR_LATIN_NAME.finditer(folded):
            s, e = m.start(1), m.end(1)
            _nm = folded[s:e]
            if _nm in _J1295_LATIN_NAME_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _nm, 0.68))
        # J1299（J-1298 盲测 PERSON 泄漏收敛）：介词 + 2 字拼音姓「to Xu in」（预检 1 GT/0 FP）。
        for m in _RE_PREP_2CHAR_SURNAME.finditer(folded):
            s, e = m.start(1), m.end(1)
            _sur = folded[s:e]
            if _sur not in _J1299_TWO_LETTER_SURNAMES:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _sur, 0.68))
        # J1299：问答发言人标签「? Li:」（预检 1 GT/0 FP）。
        for m in _RE_QA_SPEAKER_SURNAME.finditer(folded):
            s, e = m.start(1), m.end(1)
            _spk = folded[s:e]
            if _spk not in _J1299_TWO_LETTER_SURNAMES:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _spk, 0.68))
        # J1299：括号内「名,'昵称'」结构锚——「(Tianyi,'Ty',Slack@ty.xu)」（预检 1 GT/0 FP）。
        for m in _RE_PAREN_NICK_NAME.finditer(folded):
            s, e = m.start(2), m.end(2)
            _nk = folded[s:e]
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _nk, 0.68))
        # J1309（J-0457）：行尾英文签名小写 handle——「… on Wednesday. - lchen」
        # folded 成「…Wednesday.-lchen」（预检 1 GT/0 FP）。
        for m in _RE_SIG_TAIL_HANDLE.finditer(folded):
            s, e = m.start(1), m.end(1)
            _sig = folded[s:e]
            if _sig in _J1309_SIG_HANDLE_STOP:
                continue
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue
            hits.append(RuleHit("PERSON", s, e, _sig, 0.68))
        # 括号全名联动：老李（李国栋）——括号内全名按高分登记
        # （昵称+全名互证，强于人名形态主路径的先验）。
        for m in RE_NICK_PAREN.finditer(folded):
            name = m.group(1)
            if not is_plausible_person_name(name):
                continue
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if any(h.start < e and h.end > s for h in hits):
                continue  # 已有候选覆盖（主路径/ctx 路），不重复登记
            hits.append(RuleHit("PERSON", s, e, name, 0.70))
        # r486 审计 P1：负责人/法定代表人栏人名确定性规则（高置信，
        # 与 NER 候选同区间时仲裁按高分胜出；与 ORG/ADDRESS 区间重叠时
        # 同样让位——表格键值行人名通常不在机构区间内，此守卫防误伤）。
        # 守卫用轻口径（纯汉字 2-4 字 + 非 ORG 后缀结尾）：is_plausible
        # 的字级守卫（姓氏表/禁用字）会拒掉「王醒/綦晓亮」等真实短名
        # （r486 实测 4/30 漏替正是这批），标签上下文本身已是强信号。
        for m in RE_RESPONSIBLE_CTX.finditer(folded):
            s, e = m.start(1), m.end(1)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            name = m.group(1)
            if name.endswith(tuple(ORG_SUFFIXES)):
                continue
            if not _CJK_CHAR_SET.issuperset(name):
                continue
            # r821：本路用轻口径（不跑 is_plausible 字级守卫）以保住
            # 「王醒/綦晓亮」等真实短名（r486 实测），但原实现缺业务词
            # 守卫——「农业行政处罚机关负责人意见」把「意见」当人名
            # (0.92)，再经 known 路跨文传播污染标题「案件处理意见书」。
            # 与角色锚定路同款业务词守卫：真实短名不在词表，不受影响。
            if name in _common_words_active():
                continue
            # r960 审计 P0（食品企业名录「法定代表人：王国栋」整行残留，
            # 同批惠增玉/解培金均正常）：头 2 字成词（王国∈common）整名
            # 拒致真名漏检。标签上下文是强人名信号（r821 轻口径同源），
            # 名部干净（国栋∉common/hf、双字均名尾字）时放行；原 FP 面
            # 「安建设/宗整理」类名部成词仍拒（本路无 fuzz 裸词语境）。
            if name[:2] in _common_words_active() and not (
                    len(name) == 3 and name[1] in GIVEN_TAIL
                    and name[2] in GIVEN_TAIL
                    and name[1:] not in _common_words_active()
                    and name[1:] not in _HF_DICT_WORDS):
                continue
            # r954 审计 P2（案卷实测）：行文语态「经营者身份证，姓名：…」
            # 「经营者身份证照片打印件」——标签「经营者」后跟的是证件词
            # 而非人名（0.92 高分入映射表后，known 路把全卷「身份证号码/
            # 身份证照片」都换成同一假名，r954 实测 6 处）。标签后接证件
            # /材料词 = 叙述语态，不是人名栏。
            # r955：高频词典词并入同一守卫（「监事主持」「监事召集」类，
            # 章程语料 replaced=1484/2477 的主力源之一）。
            if name in _RESPONSIBLE_VALUE_DENY or name in _HF_DICT_WORDS:
                continue
            # r959 审计 P1：标签延伸机构词守卫——「监事会及董事」的标签
            # 「监事」+值首字「会」拼成机构词「监事会」（r959 已入
            # ORG_SUFFIXES），值是机构语延续而非人名栏。判据：标签+值首
            # 字（或前两字）∈ ORG_SUFFIXES 即跳过（法定代表人+张 不在
            # 后缀表不受影响）。
            _lbl = folded[m.start():m.start(1)].strip("\x00 ：:")
            if _lbl and ((_lbl + name[0]) in ORG_SUFFIXES
                         or (_lbl + name[:2]) in ORG_SUFFIXES):
                continue
            hits.append(RuleHit("PERSON", s, e, name, 0.92))

        # J1136（J-0360）：广义角色标签降档路（context 加分制的降档半边，
        # 已知 cue 的 0.95/0.92 两路保持不变）。0.70 低于主路已知重叠候选
        # 的让位语义与 r486 轻守卫一致：标签语境是信号但弱于固定标签，
        # 守卫加禁用字层。
        for m in _RE_GENERIC_ROLE_LABEL.finditer(folded):
            _lbl, name = m.group(1), m.group(2)
            # 已知 cue 让位：POSITION_WORDS（OFFICER_NAME 0.95）与
            # _RESPONSIBLE_TITLE（负责人路 0.92）已覆盖，不重复登记。
            if _lbl in _POSITION_WORDS_SET or _lbl in _RESPONSIBLE_TITLE_SET:
                continue
            # 标签本身是常用词/高频词典词/deny 词 → 非角色标签
            # （主持人/监护人/当事人类）。
            if (_lbl in _common_words_active() or _lbl in _HF_DICT_WORDS
                    or _lbl in _RESPONSIBLE_VALUE_DENY):
                continue
            s, e = m.start(2), m.end(2)
            if any(not (e <= cs or s >= ce)
                   for cs, ce in org_ranges + addr_ranges):
                continue
            if name.endswith(tuple(ORG_SUFFIXES)):
                continue
            if not _CJK_CHAR_SET.issuperset(name):
                continue
            if name in _common_words_active():
                continue
            if name[:2] in _common_words_active() and not (
                    len(name) == 3 and name[1] in GIVEN_TAIL
                    and name[2] in GIVEN_TAIL
                    and name[1:] not in _common_words_active()
                    and name[1:] not in _HF_DICT_WORDS):
                continue
            if name in _RESPONSIBLE_VALUE_DENY or name in _HF_DICT_WORDS:
                continue
            # 泛化标签语境弱：值含人名禁用字（的/了/与/年/月…）一律拒
            # （「小红生：了个娃」类跨词误连；复姓整体豁免同 is_plausible）。
            if len(name) >= 4 and name[:2] in _COMPOUND_SURNAMES_SCAN:
                pass
            elif not PERSON_FORBIDDEN_CHARS.isdisjoint(name):
                continue
            # 姓氏首字守卫（主路同款纪律）：泛化标签路 blind3 实测 2 FP
            # （「方医生：先别慌」对话归属、「护士长 夜班」排班表经 known
            # 传播）——值首字非姓氏即拒（先/夜∉姓表）。代价：表外罕见姓
            # （綦类）让位主路纪律，不破姓氏预筛基本原则。
            elif name[0] not in _SURNAME_FROZEN_SCAN \
                    and name[:2] not in _COMPOUND_SURNAMES_SCAN:
                continue
            if _lbl and ((_lbl + name[0]) in ORG_SUFFIXES
                         or (_lbl + name[:2]) in ORG_SUFFIXES):
                continue
            # 同型重叠让位：主路/昵称/负责人路已检的 span 不重复登记——
            # 本路价值仅在「主路 is_plausible 拒掉的漏检」，对已检 span
            # 提分无行为意义（同型同假名），且保 digest 逐位不变。
            if any(h.start < e and h.end > s for h in hits
                   if h.type == "PERSON"):
                continue
            hits.append(RuleHit("PERSON", s, e, name, 0.70))


def match_officer(folded: str, cfg, enabled, has_position: bool,
                  add: Callable) -> None:
    """执法人员/司法监察人名（原 match_rules 执法~司法段）。"""
    from .rules_role import build_loose_pattern  # 延迟同上
    # --- 执法人员姓名（上下文；职务词缺失的块跳过 CTX 正则）
    if "OFFICER_NAME" in enabled:
        if has_position:
            for m in RE_OFFICER_NAME_CTX.finditer(folded):
                name = _clean(m.group(1))
                if is_plausible_person_name(name):
                    add("OFFICER_NAME", m, 0.95, group=1)
        # 用户手动指定的执法人员名单，全局命中（不受职务词门控影响）
        for name in getattr(cfg, "officer_names", []) or []:
            pat = build_loose_pattern(name)
            for m in pat.finditer(folded):
                add("OFFICER_NAME", m, 0.99)

    # --- 司法监察人员姓名（默认关：不启用时不产出 span，由引擎层抑制 PERSON）
    if "JUDICIAL_NAME" in enabled and _GATE_JUDICIAL.search(folded):
        for m in RE_JUDICIAL_NAME_CTX.finditer(folded):
            name = _clean(m.group(1))
            if is_plausible_person_name(name):
                add("JUDICIAL_NAME", m, 0.95, group=1)
