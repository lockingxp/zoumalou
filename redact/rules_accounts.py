# -*- coding: utf-8 -*-
"""r946/r949 账号与主机族规则（J-0334 拆分第一批）。

从 rules.py::match_rules 拆出的五个自包含类型族：
  SOCIAL（社交通信账号）/ ID_NO（编号族）/ HOST（内网主机名）——r946
  ACCOUNT（账号族）/ SECRET（密码/密钥/验证码族）——r949

拆分依据（J-0334）：这五族互相独立、无 _emit_org 类闭包共享，仅依赖
门控变量（has_alnum/has_digit）、enabled 集合、公共命中入口 add 与
hits 列表——签名显式注入，行为逐位等价（digest 门禁
工程工具链/_digest_match_rules.py 锁 5801 段输出不变）。
"""
from __future__ import annotations

import re
from typing import Callable

from .rules_patterns import (
    AT_HANDLE_TLD_SUFFIXES,
    RE_ACCT_FIND,
    RE_ACCT_LABELED,
    RE_ACCT_LOGIN_IS,
    RE_ACCT_USERPARAM,
    RE_ACCT_USER_QUOTED,
    RE_AT_HANDLE,
    RE_DB_URL,
    RE_HOST,
    RE_ID_NO_LABELED,
    RE_ID_NO_UNLABELED,
    RE_IM_HANDLE,
    RE_IM_HANDLE_AFTER,
    RE_SECRET_KV,
    RE_SECRET_PW,
    RE_SECRET_PW_GAP,
    RE_SECRET_REDIS,
    RE_SECRET_SMS,
    RE_SECRET_TOKEN,
    RE_SECRET_TOKEN_LABELED,
    RE_SOCIAL,
)
from .validators import is_valid_id_card


class _Span:
    """手动 span 的 add 适配（等价 re.Match 的 group/span 接口）。"""

    __slots__ = ("_t", "_s", "_e")

    def __init__(self, t, s, e):
        self._t, self._s, self._e = t, s, e

    def group(self, _n=0):
        return self._t

    def span(self, _n=0):
        return (self._s, self._e)


def match_social_idno_host(folded: str, enabled, has_alnum: bool,
                           add: Callable) -> None:
    """SOCIAL / ID_NO / HOST 三族（r946）。"""
    # --- 社交通信账号（微信号/QQ/支付宝）：平台词+分隔符+账号形态 三重守卫。
    #     分数低于电话（0.85）：「微信号：13800138000」这类电话形态账号
    #     仲裁时让位给 PHONE，避免同一串被两种类型争抢。
    #     账号本体必含字母或数字（字母起头 ID 或纯数字），has_alnum 门控安全。
    if has_alnum and "SOCIAL" in enabled:
        for m in RE_SOCIAL.finditer(folded):
            if m.group(1) and m.group(1).strip():
                add("SOCIAL", m, 0.82, group=1)

    # --- 编号族 ID_NO（r946 J-0332 借鉴项 4，源 Veil）：病历号/工号/合同
    #     编号等强语义标签+值。分数 0.75：与 CASE_NO（0.80，案件编号语义
    #     更专）/DOC_NO（0.85）/PHONE（0.85，医保号后接手机号形态）重叠时
    #     让位；无重叠时独立命中。
    if has_alnum and "ID_NO" in enabled:
        for m in RE_ID_NO_LABELED.finditer(folded):
            val = m.group("val") or m.group("val2")
            if not val:
                continue
            s, e = m.span("val") if m.group("val") else m.span("val2")
            add("ID_NO", _Span(val, s, e), 0.75)
        # J1166（J-0415）：无标签编号族窄形态（HT-合同号 / E+5 员工号）
        for m in RE_ID_NO_UNLABELED.finditer(folded):
            add("ID_NO", _Span(m.group(), m.start(), m.end()), 0.75)

    # --- 内网主机名 HOST（r946 J-0332 借鉴项 5，源 Veil）：内网 TLD 与
    #     角色主机名。分数 0.70：URL（0.85）覆盖的 host 让位由 URL 承接。
    if has_alnum and "HOST" in enabled:
        for m in RE_HOST.finditer(folded):
            add("HOST", m, 0.70)


def match_accounts_secrets(folded: str, enabled, has_digit: bool,
                           has_alnum: bool, add: Callable) -> None:
    """ACCOUNT / SECRET 两族（r949）。"""
    # --- 账号族（r949 J-0332 借鉴项 10）：原裸 16~25 位数字 + Veil 标签/
    #     IM handle/@handle/连接串 user 四路。blind3 ACCOUNT 漏 40/46。
    if has_digit and "ACCOUNT" in enabled:
        for m in re.finditer(r"(?<!\d)\d{16,25}(?!\d)", folded):
            # r949：18 位身份证形状（含校验位非法的）与 15 位旧证让位给
            # ID_CARD/SUSPECT 流——裸账号 0.70 会压过 SUSPECT 0.45 把疑似
            # 号直接替换掉，破坏「非法校验位进人工复核」机制。
            # J950 审计修正：让位须以「ID_CARD/SUSPECT 流确实接得住」为
            # 前提——原实现按形状无条件让位，而 RE_ID_CARD 有年码（19|20）
            # 结构门，工单号 240618123529920006（第 7-10 位 1235）过不了门，
            # ID_CARD/SUSPECT 都不接 → 两侧全漏（案卷实测 4 处工单号泄漏）。
            # 改为：合法证号（ID_CARD 接）或结构匹配（SUSPECT 接）才让位。
            _raw = m.group(0)
            if is_valid_id_card(_raw) or re.fullmatch(
                    r"[1-9]\d{5}(?:19|20)\d{2}\d{2}\d{2}\d{3}[\dXx]", _raw) \
                    or re.fullmatch(r"[1-9]\d{5}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}", _raw):
                continue
            add("ACCOUNT", m, 0.70)
    if has_alnum and "ACCOUNT" in enabled:
        # 标签+值（对公账号 0378552190401 / Account 6230-5821-4417）
        for m in RE_ACCT_LABELED.finditer(folded):
            add("ACCOUNT", m, 0.90, group=1)
        # IM handle（家长微信 momo_xu88 / WeChat kev_1993 / 钉钉找 jiangwei_dev）：
        # 值须含 _/- 或数字（handle 形态）——排「WeChat export」类普通英文词。
        for m in RE_IM_HANDLE.finditer(folded):
            if not re.search(r"[_\-]", m.group(1)):
                continue
            add("ACCOUNT", m, 0.90, group=1)
        # @handle（@zhangsan_ops / @ty.xu）：域名形态整段丢弃——含 TLD 子串
        # 即滤（.combyWed 类胶连会把 TLD 吞进段内，endswith 检测失效）。
        for m in RE_AT_HANDLE.finditer(folded):
            _v = m.group(0).lower()
            if any(tld in _v for tld in AT_HANDLE_TLD_SUFFIXES):
                continue
            add("ACCOUNT", m, 0.85)
        # URL 查询串 user 参数（?user=svc_billing）
        for m in RE_ACCT_USERPARAM.finditer(folded):
            add("ACCOUNT", m, 0.90, group=1)
        # login is 用户名（the service login is svc_lantern）
        for m in RE_ACCT_LOGIN_IS.finditer(folded):
            add("ACCOUNT", m, 0.90, group=1)
        # 找+用户名（有事找 zhangwei_ops）
        for m in RE_ACCT_FIND.finditer(folded):
            add("ACCOUNT", m, 0.85, group=1)
        # 引号用户名（authentication failed for user "app_rw"）
        for m in RE_ACCT_USER_QUOTED.finditer(folded):
            add("ACCOUNT", m, 0.90, group=1)
        # handle 后置形态（ping xiaogao_claims on WeCom）
        for m in RE_IM_HANDLE_AFTER.finditer(folded):
            add("ACCOUNT", m, 0.90, group=1)

    # --- 密码/密钥/验证码族（r949 J-0332 借鉴项 11）：blind3 SECRET 漏 32/41。
    #     token 前缀族无需标签；密码标签+值；验证码；redis-cli -a；键值对；
    #     DB 连接串 password（user 由上面 ACCOUNT 路收）。
    if has_alnum and "SECRET" in enabled:
        for m in RE_SECRET_TOKEN.finditer(folded):
            add("SECRET", m, 0.95)
        # 标签+值（折叠胶连「tokentk_…」——独立前缀路的左边界进不去）
        for m in RE_SECRET_TOKEN_LABELED.finditer(folded):
            add("SECRET", m, 0.95, group=1)
        for m in RE_SECRET_PW.finditer(folded):
            _v = m.group(1)
            # 值须含数字或特殊字符——排「password policy」类纯英文短语；
            # 值以 2+ 小写字母开头时前 3 字符须含数字/特殊——折叠胶连把
            # 「pwd for the staging portal is X」的连接语吃进值（forthestaging…）
            if not re.search(r"[0-9!@#$%^&*()_+=?~]", _v):
                continue
            if re.match(r"[a-z]{2,}", _v) and not re.search(r"[0-9!@#$%^&*()_+=?~]", _v[:3]):
                continue
            add("SECRET", m, 0.95, group=1)
        for m in RE_SECRET_PW_GAP.finditer(folded):
            _v = m.group(1)
            # 间隔版更严：值须含特殊字符（间隔越长误伤风险越高）
            if re.search(r"[!@#$%^&*()_+=?~]", _v):
                add("SECRET", m, 0.90, group=1)
        for m in RE_SECRET_SMS.finditer(folded):
            add("SECRET", m, 0.95, group=1)
        for m in RE_SECRET_REDIS.finditer(folded):
            add("SECRET", m, 0.95, group=1)
        for m in RE_SECRET_KV.finditer(folded):
            add("SECRET", m, 0.90, group=1)
        # DB 连接串：user 走 ACCOUNT（非数字走 _social 保形）、password 走 SECRET
        for m in RE_DB_URL.finditer(folded):
            _u, _p = m.group(2), m.group(3)
            add("ACCOUNT", _Span(_u, m.start(2), m.end(2)), 0.90)
            add("SECRET", _Span(_p, m.start(3), m.end(3)), 0.95)
        # J1251（J-0448）：表格行「设备型号 + 账号 + IP」锚定账号——
        # 「ThinkPad T14 shaowb 10.20.3.45」。folded 删拉丁空格故连写；
        # 设备型号与 IPv4 两侧强结构锚，避免裸小写词误召。盲测 1 GT/0 FP。
        if "ACCOUNT" in enabled:
            _acct_stop = frozenset(("admin", "root", "user", "guest", "test",
                                    "login", "password", "system", "service"))
            for m in re.finditer(
                    r"(?:ThinkPad|MacBook|Laptop)[A-Z]?\d+[A-Za-z0-9]*?"
                    r"([a-z][a-z0-9_]{2,15}?)"
                    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
                    folded):
                _v = m.group(1)
                if _v in _acct_stop:
                    continue
                add("ACCOUNT", _Span(_v, m.start(1), m.end(1)), 0.85)
