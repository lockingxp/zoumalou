# -*- coding: utf-8 -*-
"""输出路径规划与文件名脱敏族（J-0321 上帝文件拆分，自 pipeline.py 下沉）。

自包含块：7 个函数，仅依赖 os + config 常量，不依赖 pipeline.py 模块级状态；
pipeline.py 门面 re-export 全部符号，保持 redact.pipeline.<旧名> 引用路径不变。
行为逐字等价由 _pipeline_split_baseline.py + fast/全量回归锁定。
"""
from __future__ import annotations

import os

from .config import OUT_DIR_SUFFIX, OUT_FILE_SUFFIX, OUTPUT_EXT_MAP


def out_root_for(src: str) -> str:
    """文件夹输入时的输出根目录：<源文件夹的父目录>/<源文件夹名>_脱敏。

    r80 变更：从「建在源文件夹**内**」改为「建在源文件夹**同级**（父目录下），
    避免脱敏产物和原件混在同一目录、也避免递归扫描时把刚生成的输出又吃进来。
    r176 变更：内部镜像子目录树的**每一个目录段与文件段**都加 _脱敏 后缀
    （根 A_脱敏 已带后缀，保持不变；见 plan()）。
    """
    src = src.rstrip(os.sep)
    parent = os.path.dirname(src) or "."
    name = os.path.basename(src) or "output"
    return os.path.join(parent, name + OUT_DIR_SUFFIX)


def _norm(value: str) -> str:
    """路径规整，便于比较（Windows 上统一分隔符与大小写）。"""
    return os.path.normcase(os.path.normpath(os.path.abspath(value)))


def out_name_for(filename: str, suffix: str = OUT_FILE_SUFFIX) -> str:
    """文件名加后缀：询问笔录.docx -> 询问笔录_脱敏.docx。

    r355：产物扩展名按 OUTPUT_EXT_MAP 映射（.msg -> .eml，重建为标准
    RFC822；查 batch_runner.find_output 同步识别该映射）。
    """
    stem, ext = os.path.splitext(filename)
    return stem + suffix + OUTPUT_EXT_MAP.get(ext.lower(), ext)


def _mapping_recall_segment(seg: str, mapping) -> str:
    """r007：文件名字号回收——「事先告知11肥料康荀」里的「康荀」是映射键
    「蓬莱市大辛店镇康荀农资经销处」的子串，规则通道认不出 2 字字号，
    文件名脱敏后仍留字号明文（r007 实测 18 个文件）。

    做法：建映射键的 2-gram 索引，找 seg 与某键的**最长公共子串**
    （≥2 字）；多个键命中同一段且替换片段不一致（「肥料」类通用词散布
    多键、假名片段各异）则视为歧义跳过——只替换唯一可辨的字号片段。
    假名等长（r198 起所有类型等长），按键内偏移取对应假名片段，保证
    与正文同源同假值。
    """
    if not seg or mapping is None:
        return seg
    try:
        entries = [(k[1], v, k[0]) for k, v in mapping.entries.items()
                   if len(k[1]) >= 3 and len(v) == len(k[1])
                   # r016：括号不成对的 ORG 键不回收（污染键——文件名括注
                   # 被 ORG 卷入所建，其 2-gram 会把「调查笔录」类结构词
                   # 误召回；与 engine._org_fragment_chunk 同款守卫）
                   and not (k[0] == "ORG"
                            and (k[1].count("(") != k[1].count(")")
                                 or k[1].count("（") != k[1].count("）")))]
    except Exception:
        return seg
    if not entries:
        return seg
    idx = {}
    for orig, fake, ktype in entries:
        for j in range(len(orig) - 1):
            idx.setdefault(orig[j:j + 2], []).append((orig, fake, j, ktype))
    # 每个候选片段（seg 区间）→ (替换片段, 源键) 集合
    span_reps = {}
    for i in range(len(seg) - 1):
        for orig, fake, j, ktype in idx.get(seg[i:i + 2], ()):
            a, b = i, j
            while a > 0 and b > 0 and seg[a - 1] == orig[b - 1]:
                a -= 1
                b -= 1
            c, d = i + 2, j + 2
            while c < len(seg) and d < len(orig) and seg[c] == orig[d]:
                c += 1
                d += 1
            if c - a >= 2:
                span_reps.setdefault((a, c), set()).add(
                    (fake[b:d], orig, ktype))
    if not span_reps:
        return seg
    # 最长且替换唯一可辨的片段。r462：一次收集全部唯一片段、按长度降序
    # 应用于互不重叠区间——原实现只换最长一个，双字号文件名（「康荀与妮丹」）
    # 会留第二个字号明文（半换半留，与 r007「消除半换半留」的目标相悖）。
    # 片段在替换前全部算好，不会在假名上二次匹配（假名也是 CJK，重跑会
    # 撞其他键的 2-gram 产生误回收）。
    # r016：唯一性判据细化——同源多键（长键包含短键，即同一实体的
    # 「纯字号」与「区划+字号」两种映射形态，如「梦汐超市」与
    # 「烟台市蓬莱区梦汐超市」对 seg 中「梦汐」各给「海河」与「某某」）
    # 取**最短键**的替换（纯字号假名，可读性最好）；仅异源歧义（不同实体
    # 共享 2-gram，如「XX超市」与「YY超市」共享「超市」）维持放弃。
    applied = []  # (a, c, rep)：互不重叠、各自唯一
    for (a, c), reps in sorted(span_reps.items(),
                               key=lambda kv: -(kv[0][1] - kv[0][0])):
        if len(reps) != 1:
            # r452 审计 P2：同长键并列必须全序决出——set 迭代序随
            # PYTHONHASHSEED 漂移，同一实体 ORG+ADDRESS 双键（「烟台支队」
            # 同文本两类型注册）的假名跨运行不一致（e2e digest 漂移根源）。
            # 类型偏好 ORG 优先（「支队/大队」是机构不是地址），再按键
            # 文本、假名字典序，保证任何运行同一选择。
            pairs = sorted(reps, key=lambda p: (len(p[1]),
                                                0 if p[2] == "ORG" else 1,
                                                p[1], p[0]))
            shortest = pairs[0]
            if not all(shortest[1] in p[1] for p in pairs):
                continue            # 异源歧义：不同实体共享片段，放弃
            rep = shortest[0]       # 同源：取最短键（纯字号）替换
        else:
            rep = next(iter(reps))[0]
        if any(a < cc and ac < c for ac, cc, _ in applied):
            continue
        applied.append((a, c, rep))
    if not applied:
        return seg
    applied.sort()
    out = []
    pos = 0
    for a, c, rep in applied:
        out.append(seg[pos:a])
        out.append(rep)
        pos = c
    out.append(seg[pos:])
    return "".join(out)


def _redact_name_segment(seg: str, engine, mapping, log=None) -> str:
    """r362：对文件名主体/目录段做实体脱敏，与正文共用 engine+mapping。

    用引擎识别 + 映射表生成假名，保证「文件名里的张三」与「正文里的张三」
    得到同一个假名（跨文件一致）。识别不到实体时原样返回。

    r416：失败不再静默——redact_filenames 默认 True 后，回退原名等于
    文件名明文外泄，必须显式让人工核查。
    r007：引擎识别之后叠加映射子串回收（_mapping_recall_segment）——
    文件名里的 2-4 字个体户字号（妮丹/康荀/英睿/禾瑞/友谊百货）没有
    行业后缀语境，规则认不出，但它们是正文映射键的子串。
    r016：括号是文件名的结构分隔符（「调查笔录(于瑞莲)」的括号=人物
    注记、「(9梦汐)事先告知」的括号=序号+字号），整段送引擎会把
    「笔录(于瑞莲」整体当 ORG（ORG 正则字符类含括号），替换后左括号
    丢失、右括号悬空。按括号切分，各子段独立脱敏再原样拼回括号。
    """
    if not seg:
        return seg
    import re as _re
    if _re.search(r"[()（）]", seg):
        parts = _re.split(r"([()（）])", seg)
        out = []
        for p in parts:
            if not p:
                continue
            if p in ("(", ")", "（", "）"):
                out.append(p)
            else:
                out.append(_redact_name_segment_core(p, engine, mapping, log))
        return "".join(out)
    return _redact_name_segment_core(seg, engine, mapping, log)


def _redact_name_segment_core(seg: str, engine, mapping, log=None) -> str:
    """括号切分后的无括号子段脱敏（_redact_name_segment 的实现体）。"""
    if not seg:
        return seg
    try:
        from .textnorm import FoldedText
        from .engine import apply_spans_to_chars
        folded = FoldedText(seg)
        spans = engine.find(folded, mapping)
        if not spans:
            recalled = _mapping_recall_segment(seg, mapping)
            if recalled != seg:
                return recalled
            return seg
        chars = list(seg)
        apply_spans_to_chars(
            folded, spans, chars,
            # r473：cfg 经 engine 代理取（_redact_name_segment_core 无 cfg
            # 参数；_ThreadSafeEngine 已代理 cfg 属性）。
            pad_equal_length=(getattr(getattr(engine, "cfg", None),
                                      "strategy", "") != "placeholder"))
        out = "".join(chars)
        if out == seg:
            out = _mapping_recall_segment(seg, mapping)
        return out
    except Exception as exc:
        if log:
            log(f"⚠ 文件名脱敏失败，已回退原名（请人工核查该文件名是否含敏感信息）："
                f"{seg!r}（{type(exc).__name__}: {exc})")
        return seg


def _redact_output_path(dst: str, root: str, engine, mapping, log=None) -> str:
    """r362：对输出路径的相对段（含文件名主体）逐段脱敏，保留扩展名与后缀。"""
    if not dst or not root:
        return dst
    rel = os.path.relpath(dst, root)
    parts = rel.split(os.sep)
    new_parts = []
    for i, part in enumerate(parts):
        if i == len(parts) - 1:
            stem, ext = os.path.splitext(part)
            # 保留末尾 _脱敏 后缀，只脱敏它之前的主体
            if stem.endswith(OUT_FILE_SUFFIX):
                core = stem[:-len(OUT_FILE_SUFFIX)]
                new_parts.append(_redact_name_segment(core, engine, mapping, log)
                                 + OUT_FILE_SUFFIX + ext)
            else:
                new_parts.append(_redact_name_segment(stem, engine, mapping, log) + ext)
        else:
            if part.endswith(OUT_DIR_SUFFIX):
                core = part[:-len(OUT_DIR_SUFFIX)]
                new_parts.append(_redact_name_segment(core, engine, mapping, log)
                                 + OUT_DIR_SUFFIX)
            else:
                new_parts.append(_redact_name_segment(part, engine, mapping, log))
    return os.path.join(root, *new_parts)


