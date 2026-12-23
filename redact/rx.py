# -*- coding: utf-8 -*-
"""J995（J-0359）：正则超时防护代理层。

背景（J994 竞品借鉴 Presidio）：pattern_recognizer 用 regex 模块
finditer(timeout=60s)，TimeoutError 捕获后跳过该 pattern 不中断分析。
走马楼 234 条正则此前无运行时超时兜底，案卷超长文本（10MB+）遇
catastrophic backtracking 会挂死整个脱敏流程。

设计：
- regex 库可用时，编译走 regex（与标准 re 高度兼容，超集），所有
  扫描/替换调用自动带 timeout=TIMEOUT_SECONDS；超时记 warning 并返回
  空结果（finditer→空迭代、search/match→None、findall→[]、sub→原串），
  流程继续。
- regex 不可用时降级标准 re（无超时，功能等价）。
- 模块级 re 常量（I/S/M/U/X/A…）与未覆盖 API 经 PEP 562 __getattr__
  透传标准 re。

使用：`from . import rx as re`（替代 `import re`），调用点零改动。
"""
from __future__ import annotations

import logging
import re as _re

try:
    import regex as _rx
except ImportError:  # 防御：产品依赖纪律要求 regex 必装，此处仅保底
    _rx = None

TIMEOUT_SECONDS = 60.0

_LOG = logging.getLogger(__name__)

# regex 编译产物的判别（regex 引擎 Pattern.__module__ 为 '_regex'；
# 降级时 _cp 是 re.Pattern，无 timeout 能力）
_REGEX_MODULES = ("regex", "_regex") if _rx is not None else ()


def _raw_compile(pattern, flags=0):
    """编译为 regex 引擎 Pattern；失败时降级标准 re。"""
    if _rx is not None:
        try:
            return _rx.compile(pattern, flags)
        except Exception:  # noqa: BLE001 罕见语法差异，降级保功能
            _LOG.debug("regex 编译降级标准 re：%r", pattern[:80])
    return _re.compile(pattern, flags)


class _TimeoutPattern:
    """带超时兜底的 Pattern 代理。

    finditer/findall/sub/search/match/fullmatch 统一走超时包装；
    split 与属性经 __getattr__ 透传。
    """

    __slots__ = ("_cp", "_rx_ok")

    def __init__(self, cp):
        self._cp = cp
        # 构造时预判引擎（regex 引擎 Pattern.__module__ 为 '_regex'），
        # 热路径免每调用类型检查
        self._rx_ok = bool(_REGEX_MODULES) and type(cp).__module__ in _REGEX_MODULES

    # ---- 常用属性透传（热路径免 __getattr__）----
    @property
    def pattern(self):
        return self._cp.pattern

    @property
    def flags(self):
        return self._cp.flags

    @property
    def groups(self):
        return self._cp.groups

    @property
    def groupindex(self):
        return self._cp.groupindex

    def __getattr__(self, name):
        return getattr(self._cp, name)

    def __repr__(self):
        return "rx(%r)" % (self._cp.pattern,)

    def __eq__(self, other):
        if isinstance(other, _TimeoutPattern):
            return self._cp == other._cp
        return self._cp == other

    def __hash__(self):
        return hash(self._cp)

    # ---- 超时包装的扫描/替换（性能：构造时预判引擎，热路径免类型检查；
    #      finditer 用 C 层 list() 物化捕获迭代期超时，免生成器逐项开销）----
    def finditer(self, string, *args, **kwargs):
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return list(self._cp.finditer(string, *args, **kwargs))
            except TimeoutError:
                return _timeout_log(self._cp) or []
        return self._cp.finditer(string, *args, **kwargs)

    def findall(self, string, *args, **kwargs):
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return self._cp.findall(string, *args, **kwargs)
            except TimeoutError:
                return _timeout_log(self._cp) or []
        return self._cp.findall(string, *args, **kwargs)

    def search(self, string, *args, **kwargs):
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return self._cp.search(string, *args, **kwargs)
            except TimeoutError:
                return _timeout_log(self._cp)
        return self._cp.search(string, *args, **kwargs)

    def match(self, string, *args, **kwargs):
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return self._cp.match(string, *args, **kwargs)
            except TimeoutError:
                return _timeout_log(self._cp)
        return self._cp.match(string, *args, **kwargs)

    def fullmatch(self, string, *args, **kwargs):
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return self._cp.fullmatch(string, *args, **kwargs)
            except TimeoutError:
                return _timeout_log(self._cp)
        return self._cp.fullmatch(string, *args, **kwargs)

    def sub(self, repl, string, *args, **kwargs):
        # sub 签名是 sub(repl, string, ...)——repl 在 string 前，
        # 与 finditer/search 的 (string, ...) 相反（J995 踩坑）
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return self._cp.sub(repl, string, *args, **kwargs)
            except TimeoutError:
                return _timeout_log(self._cp) or string
        return self._cp.sub(repl, string, *args, **kwargs)

    def subn(self, repl, string, *args, **kwargs):
        if self._rx_ok:
            kwargs.setdefault("timeout", TIMEOUT_SECONDS)
            try:
                return self._cp.subn(repl, string, *args, **kwargs)
            except TimeoutError:
                return _timeout_log(self._cp) or (string, 0)
        return self._cp.subn(repl, string, *args, **kwargs)


def _timeout_log(cp):
    """超时日志；返回 None 供调用方按需换成空结果。"""
    _LOG.warning(
        "正则超时（%.0fs，已跳过）：%s", TIMEOUT_SECONDS,
        str(getattr(cp, "pattern", "?"))[:80],
    )
    return None


# ---- 512 编译缓存（R976 口径：regex 引擎无内部缓存，无缓存=每次调用
#      重编译约 10µs，内联串模式热路径较标准 re 慢一个数量级）。
#      语义对齐 CPython re._cache：满 512 整表清除；缓存的是无状态代理
#      _TimeoutPattern（只读透传，共享安全）。
_COMPILE_CACHE: dict = {}
_COMPILE_CACHE_MAX = 512


def compile(pattern, flags=0):
    key = (pattern, flags)
    cp = _COMPILE_CACHE.get(key)
    if cp is None:
        cp = _TimeoutPattern(_raw_compile(pattern, flags))
        if len(_COMPILE_CACHE) >= _COMPILE_CACHE_MAX:
            _COMPILE_CACHE.clear()
        _COMPILE_CACHE[key] = cp
    return cp


def purge():
    _COMPILE_CACHE.clear()
    _re.purge()


# 模块级便捷函数（全串扫描同样有回溯风险，统一走超时代理）
def search(pattern, string, flags=0):
    return compile(pattern, flags).search(string)


def match(pattern, string, flags=0):
    return compile(pattern, flags).match(string)


def fullmatch(pattern, string, flags=0):
    return compile(pattern, flags).fullmatch(string)


def findall(pattern, string, flags=0):
    return compile(pattern, flags).findall(string)


def finditer(pattern, string, flags=0):
    return compile(pattern, flags).finditer(string)


def sub(pattern, repl, string, count=0, flags=0):
    return compile(pattern, flags).sub(repl, string, count)


def split(pattern, string, maxsplit=0, flags=0):
    return compile(pattern, flags).split(string, maxsplit)


# flags 常量与其余 API 透传标准 re（PEP 562）
globals().update(
    {k: v for k, v in vars(_re).items() if k.isupper() or k in ("Pattern",)}
)


def __getattr__(name):
    return getattr(_re, name)
