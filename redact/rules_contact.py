# -*- coding: utf-8 -*-
"""联系方式识别族（J-0334 第二批，自 rules.py::match_rules 拆出）。

PHONE / EMAIL / URL / IP_ADDR 四族。拆分依据与等价性口径同 rules_ids。
"""
from __future__ import annotations

from typing import Callable, List

from .rules_base import RuleHit
from .rules_patterns import (
    RE_EMAIL,
    RE_BARE_DOMAIN_CN,
    RE_IP,
    RE_PHONE_400,
    RE_PHONE_INTL,
    RE_PHONE_INTL_GENERIC,
    RE_PHONE_LAND,
    RE_PHONE_MOBILE,
    RE_PHONE_MOBILE_LOOSE,
    RE_URL,
    _IP_CTX_RE,
    is_valid_ipv4,
)


def match_contact(folded: str, cfg, enabled, has_digit, has_cn_run, add: Callable, hits: List[RuleHit]) -> None:
    """电话/邮箱/网址/IP（原 match_rules 电话~IP 段）。"""
    # --- 电话（r113：含中文数字混淆形态，门控单独放宽）
    if (has_digit or has_cn_run) and "PHONE" in enabled:
        for m in RE_PHONE_INTL.finditer(folded):
            add("PHONE", m, 0.85)
        # r362：宽松模式用多分隔符正则替换标准手机号正则（不是追加，避免重复命中）
        mobile_re = (RE_PHONE_MOBILE_LOOSE
                     if getattr(cfg, "loose_detection", False)
                     else RE_PHONE_MOBILE)
        for m in mobile_re.finditer(folded):
            add("PHONE", m, 0.85)
        for m in RE_PHONE_400.finditer(folded):
            add("PHONE", m, 0.85)
        # r150：国际电话格式——+1-202-555-0123 / +44-20-7946-0958
        for m in RE_PHONE_INTL_GENERIC.finditer(folded):
            add("PHONE", m, 0.70)
        for m in RE_PHONE_LAND.finditer(folded):
            add("PHONE", m, 0.70)

    # --- 邮箱（必含 @，C 层子串门控）
    if "@" in folded and "EMAIL" in enabled:
        for m in RE_EMAIL.finditer(folded):
            add("EMAIL", m, 0.85)

    # --- 网址/链接（在线文书、证据链接；正则即可靠，借鉴 pii.engineer
    #     "Simple regex for emails/IPs beats NER every time"）
    #     前缀只有 http(s):// 与 www. 两种，C 层子串门控绝对安全。
    if ("http" in folded or "www" in folded) and "URL" in enabled:
        for m in RE_URL.finditer(folded):
            add("URL", m, 0.90)
        # r972 审计 P2：URL 被换行截断（「http://roadshow.\nsseinfo.com/
        # questionCollection.do」）——folded 换行硬边界致 RE_URL 域名断开、
        # 整条链接明文残留。仿 J761c 跨行键补召：去换行视图跑同一正则，
        # 坐标映射回 folded，只收「原文区间含换行」的命中（连续形态主路径
        # 已覆盖，避免重复）。URL 字符集不含换行，去换行不会越界吞中文正文。
        if "\n" in folded:
            _u_chars, _u_pos = [], []
            for _i, _ch in enumerate(folded):
                if _ch in "\r\n":
                    continue
                _u_chars.append(_ch)
                _u_pos.append(_i)
            _u_norm = "".join(_u_chars)
            for _m in RE_URL.finditer(_u_norm):
                _s = _u_pos[_m.start()]
                _e = _u_pos[_m.end() - 1] + 1
                if "\n" not in folded[_s:_e]:
                    continue  # 连续形态主路径已收，只补跨行
                hits.append(RuleHit("URL", _s, _e, _m.group(), 0.90))

    # J1287（J1286 噪声残留根治）：裸域名（无协议头/www）挂 URL 族，0.85 让位
    # 完整 URL（0.90）。仅中国机构/企业域后缀，左界排除 @ . _ - /，不侵入邮箱域
    # 与 URL 内部；门控 ".cn" 子串避开绝大多数无域名的文档。
    if "URL" in enabled and "cn" in folded.lower():
        for m in RE_BARE_DOMAIN_CN.finditer(folded):
            add("URL", m, 0.85)

    # --- IP 地址：格式合法 + 上下文词（防软件版本号 2.3.1.4 误伤）
    if has_digit and "IP_ADDR" in enabled:
        for m in RE_IP.finditer(folded):
            if not is_valid_ipv4(m.group(1)):
                continue
            # 版本号守卫：点分串紧邻「版本」且非网络语境（无 IP/地址 词）时，
            # 视为软件版本号而非 IP（如 软件版本号2.3.1.4）。
            pre = folded[max(0, m.start() - 6): m.start()]
            if "版本" in pre and "IP" not in pre and "地址" not in pre:
                continue
            # r943（J-0332 借鉴项 5，源：Veil 私网段直抓规则）：私网保留段
            # （10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）不可能是公网软件
            # 版本号（版本号不会用 10./172.16-31./192.168. 前缀段），跳过
            # 网络语境词要求直接收——blind3 实测 IP 泄漏 80% 主因是语境守卫
            # 漏掉「内网IP 10.2.3.4」无 cue 形态。版本守卫保持在前不放松。
            _o = m.group(1).split(".")
            if (_o[0] == "10"
                    or (_o[0] == "172" and 16 <= int(_o[1]) <= 31)
                    or (_o[0] == "192" and _o[1] == "168")):
                add("IP_ADDR", m, 0.90, group=1)
                continue
            ctx = folded[max(0, m.start() - 25): m.end() + 25]
            if _IP_CTX_RE.search(ctx):
                add("IP_ADDR", m, 0.90, group=1)
