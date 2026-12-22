# -*- coding: utf-8 -*-
"""规则层零依赖基座（J-0334 第二批下沉）。

承载门面 rules.py 与各 rules_* 族模块共同需要的最小符号集：
  * RuleHit —— 规则命中结构（原 rules.py）
  * _clean  —— 匹配串清洗（原 rules.py；_RE_CLEAN 取自 rules_person）
  * _overlaps_any / _PreparedRanges / prepare_ranges —— 区间相交
    二分查询（原 rules_role.py）

依赖方向：rules_base → rules_person（仅 _RE_CLEAN）→ dictionary，
单向无环；任何 rules_* 模块可直接导入本模块，不构成循环。
"""
from __future__ import annotations

import bisect
from typing import Iterable, Tuple

from .rules_person import _RE_CLEAN


class RuleHit:
    __slots__ = ("type", "start", "end", "text", "score", "category")

    def __init__(self, type_: str, start: int, end: int, text: str, score: float,
                 category: str = ""):
        self.type = type_
        self.start = start
        self.end = end
        self.text = text
        self.score = score
        # r488：PRODUCT 品类（农药/水产/肥料/种子/通用）——引号品牌名匹配时
        # 按邻接品类词编码，驱动假名池选品（类别保真：农药假名仍是农药名）。
        # 其余类型恒为 ""。
        self.category = category

    def __repr__(self) -> str:  # pragma: no cover
        return f"<{self.type} {self.text!r} {self.score}>"


def _clean(text: str) -> str:
    """去掉匹配串中的折叠哨兵与分隔符，得到纯实体文本。"""
    return _RE_CLEAN.sub("", text)


def _overlaps_any(s: int, e: int, ranges: Iterable[Tuple[int, int]]) -> bool:
    """[s,e) 是否与任一 [rs,re_) 相交（半开区间，相邻不算相交）。

    r330 吞吐优化：原实现每次线性遍历全部区间；_scan_persons 对每段文本要
    调数千次，累计占规则层约 38%。改为「按 start 排序 + 前缀最大 end +
    二分」：一次预处理 O(m log m)，每次查询 O(log m)。预处理成本由调用方
    通过 prepare_ranges 承担；未预处理时退回线性，保证旧调用点零行为变化。
    """
    if ranges is None:
        return False
    if isinstance(ranges, _PreparedRanges):
        return ranges.overlaps(s, e)
    return any(not (e <= rs or s >= re_) for rs, re_ in ranges)


class _PreparedRanges:
    """预处理的只读区间集：bisect 查询是否与 [s,e) 相交。"""

    __slots__ = ("_starts", "_max_ends")

    def __init__(self, ranges):
        items = sorted(((rs, re_) for rs, re_ in ranges if rs < re_),
                       key=lambda x: x[0])
        self._starts = [a for a, _ in items]
        # 前缀最大 end：对任意 idx，max(ends[0..idx]) 覆盖所有 start<=该值的区间
        running = -1
        self._max_ends = []
        for _, b in items:
            running = max(running, b)
            self._max_ends.append(running)

    def overlaps(self, s: int, e: int) -> bool:
        if not self._starts:
            return False
        # 找最后一个 start < e 的区间下标；其前缀最大 end > s 即相交
        i = bisect.bisect_left(self._starts, e) - 1
        return i >= 0 and self._max_ends[i] > s


def prepare_ranges(ranges):
    """把静态区间列表预处理成 O(log m) 查询结构；空返回 None 走原路径。"""
    items = list(ranges)
    return _PreparedRanges(items) if items else None
