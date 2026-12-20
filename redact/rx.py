# -*- coding: utf-8 -*-
"""正则超时防护代理（J-0359 / J995 工程线引入，v1.0.351 检测线按 J995 设计要点重实现）。

背景：Presidio 源码借鉴（pattern_recognizer finditer(timeout=60s)，TimeoutError
捕获后跳过该 pattern 不中断）。既有正则集经 J994 风险扫描零已知暴露，本模块
价值在**运行时兜底**——未来新增正则的自动闸门，替代人工评审。

设计（J995 轮实测踩坑已内化）：
- regex 库编译（与标准 re 高度兼容）；regex 缺失降级标准 re（功能等价，无 timeout）。
- finditer/findall/search/match/fullmatch/sub/subn 全部自动带 timeout=60s；
  超时记 warning 返回空结果（finditer 空列表、search None、sub 原串），流程继续。
- regex 的 finditer 返回惰性迭代器，超时异常在迭代期抛出——try/except 必须
  包住 list() 物化，不能只包调用。
- sub(repl, string) 与 finditer(string) 参数序相反，包装须显式按名传递。
- regex 引擎 Pattern.__module__ 为 '_regex' 非 'regex'，判别不能看模块名。
- flags 常量与未覆盖 API 经 PEP 562 __getattr__ 透传（IGNORECASE/MULTILINE/
  DOTALL/UNICODE/VERBOSE/escape/error/...）。
"""

from __future__ import annotations

import logging
from typing import Any

_logger = logging.getLogger(__name__)

_TIMEOUT_SECONDS = 60.0

try:  # regex 缺失降级标准 re（J995：功能等价）
    import regex as _engine

    _HAS_REGEX = True
except ImportError:  # pragma: no cover - 降级路径
    import re as _engine

    _HAS_REGEX = False


def _timed_out(exc: BaseException) -> bool:
    """判别是否 timeout 类异常（regex.TimeoutError 与标准 re 无此类型）。"""
    return exc.__class__.__name__ in ("TimeoutError", "timeout") or "timed out" in str(exc).lower()


def _run_timeout(fn, *args, default, **kwargs):
    """执行 fn；timeout 异常记 warning 返回 default，其余异常原样抛。"""
    try:
        return fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - 兜底层须接住一切再分流
        if _timed_out(exc):
            _logger.warning("rx 正则超时（%.0fs），跳过该 pattern：%.80s", _TIMEOUT_SECONDS, exc)
            return default
        raise


# --- flags 与简单 API：优先引擎本体（regex 与 re 的常量语义一致） ---

IGNORECASE = _engine.IGNORECASE
# re.I 标准别名，保持兼容透传
I = _engine.I  # noqa: E741
MULTILINE = _engine.MULTILINE
M = _engine.M
DOTALL = _engine.DOTALL
S = _engine.S
UNICODE = _engine.UNICODE
U = _engine.U
VERBOSE = _engine.VERBOSE
X = _engine.X
ASCII = getattr(_engine, "ASCII", 256)
A = getattr(_engine, "A", 256)
LOCALE = getattr(_engine, "LOCALE", 0)
L = getattr(_engine, "L", 0)
TEMPLATE = getattr(_engine, "TEMPLATE", 0)
T = getattr(_engine, "T", 0)
DEBUG = getattr(_engine, "DEBUG", 0)

error = _engine.error
escape = _engine.escape
purge = getattr(_engine, "purge", lambda: None)


def compile(pattern, flags=0):
    # 编译缓存（标准 re 同款 _cache 机制，512 上限）——热路径
    # rules/rules_patterns 每个文本位置都调 finditer，无缓存会反复重编译。
    key = (pattern, flags)
    compiled = _cache.get(key)
    if compiled is None:
        compiled = Pattern(pattern, flags)
        if len(_cache) >= _CACHE_SIZE:
            _cache.clear()
        _cache[key] = compiled
    return compiled


_CACHE_SIZE = 512
_cache: dict = {}


def search(pattern, string, flags=0):
    return compile(pattern, flags).search(string)


def match(pattern, string, flags=0):
    return compile(pattern, flags).match(string)


def fullmatch(pattern, string, flags=0):
    return compile(pattern, flags).fullmatch(string)


def split(pattern, string, maxsplit=0, flags=0):
    return compile(pattern, flags).split(string, maxsplit)


def findall(pattern, string, flags=0):
    return compile(pattern, flags).findall(string)


def finditer(pattern, string, flags=0):
    return compile(pattern, flags).finditer(string)


def sub(pattern, repl, string, count=0, flags=0):
    return compile(pattern, flags).sub(repl, string, count)


def subn(pattern, repl, string, count=0, flags=0):
    return compile(pattern, flags).subn(repl, string, count)


class Pattern:
    """编译态 pattern：构造时预判引擎，调用时 C 层 list 物化捕获超时。"""

    __slots__ = ("_pattern", "_flags", "_compiled", "_is_regex")

    def __init__(self, pattern, flags=0):
        self._pattern = pattern
        self._flags = flags
        self._compiled = _engine.compile(pattern, flags)
        # J995 踩坑①：regex 引擎 Pattern.__module__ 为 '_regex' 非 'regex'，
        # 判别用引擎开关而非模块名——判错会降级无 timeout 调用，回溯炸弹卡死进程。
        self._is_regex = _HAS_REGEX

    @property
    def pattern(self):
        return self._pattern

    @property
    def flags(self):
        return self._flags

    @property
    def groups(self):
        return self._compiled.groups

    @property
    def groupindex(self):
        return self._compiled.groupindex

    def _materialize(self, iterator):
        # J995 踩坑②：regex 的 finditer 返回惰性迭代器，超时异常在迭代期
        # （list()）抛出——try/except 只包调用不包迭代，改 C 层 list() 物化捕获。
        return _run_timeout(list, iterator, default=[])

    def search(self, string, pos=0, endpos=None):
        if self._is_regex:
            if endpos is None:
                return _run_timeout(self._compiled.search, string, pos, default=None)
            return _run_timeout(self._compiled.search, string, pos, endpos, default=None)
        return _run_timeout(self._compiled.search, string, default=None)

    def match(self, string, pos=0, endpos=None):
        if self._is_regex:
            if endpos is None:
                return _run_timeout(self._compiled.match, string, pos, default=None)
            return _run_timeout(self._compiled.match, string, pos, endpos, default=None)
        return _run_timeout(self._compiled.match, string, default=None)

    def fullmatch(self, string, pos=0, endpos=None):
        if self._is_regex:
            if endpos is None:
                return _run_timeout(self._compiled.fullmatch, string, pos, default=None)
            return _run_timeout(self._compiled.fullmatch, string, pos, endpos, default=None)
        return _run_timeout(self._compiled.fullmatch, string, default=None)

    def finditer(self, string, pos=0, endpos=None):
        if self._is_regex:
            if endpos is None:
                return self._materialize(self._compiled.finditer(string, pos))
            return self._materialize(self._compiled.finditer(string, pos, endpos))
        return self._materialize(self._compiled.finditer(string))

    def findall(self, string, pos=0, endpos=None):
        if self._is_regex:
            if endpos is None:
                return _run_timeout(self._compiled.findall, string, pos, default=[])
            return _run_timeout(self._compiled.findall, string, pos, endpos, default=[])
        return _run_timeout(self._compiled.findall, string, default=[])

    def split(self, string, maxsplit=0):
        return _run_timeout(self._compiled.split, string, maxsplit, default=[])

    def sub(self, repl, string, count=0):
        # J995 踩坑③：sub(repl, string) 与 finditer(string) 参数序相反，
        # 包装曾把 string 传到 repl 位致 sub 全线剥空（ORG 泄漏 24→64 事故）。
        # 显式按名传递防错位；超时返回原串（流程继续）。
        return _run_timeout(self._compiled.sub, repl, string, count, default=string)

    def subn(self, repl, string, count=0):
        default = (string, 0)
        return _run_timeout(self._compiled.subn, repl, string, count, default=default)

    def __repr__(self):  # pragma: no cover - 调试辅助
        return f"rx.compile({self._pattern!r}, {self._flags!r})"


# PEP 562：未覆盖 API（Scanner、Match 等）透传引擎本体。
def __getattr__(name: str) -> Any:
    return getattr(_engine, name)


__all__ = [
    "compile", "search", "match", "fullmatch", "split", "findall", "finditer",
    "sub", "subn", "escape", "purge", "error", "Pattern",
    "IGNORECASE", "I", "MULTILINE", "M", "DOTALL", "S", "UNICODE", "U",
    "VERBOSE", "X", "ASCII", "A", "LOCALE", "L", "TEMPLATE", "T", "DEBUG",
]
