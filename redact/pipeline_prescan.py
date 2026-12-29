# -*- coding: utf-8 -*-
"""预扫描与格式嗅探族（J-0321 上帝文件拆分，自 pipeline.py 下沉）。

自包含块：11 个函数，仅依赖标准库 + formats/* + textnorm，不依赖 pipeline.py
模块级状态；pipeline.py 门面 re-export 全部符号，保持 redact.pipeline.<旧名>
引用路径不变。行为逐字等价由 _pipeline_split_baseline.py + fast/全量回归锁定。
"""
from __future__ import annotations

from email import message_from_binary_file


def _prescan_folded(src: str):
    """r013：两遍处理的预扫描文本块提取（只读，不写盘）。

    与主路径同粒度切块，使主遍 find() 的候选缓存按文本命中——预扫描付一次
    NER，主遍零重复推理。r451：覆盖面从 docx(document.xml)/doc/txt 扩到全部
    文本层廉价格式——并行主遍共享映射表，未覆盖格式的键只能在主遍建（先后
    不定），后建键无法回填先处理的同形值，under-mask 风险随并行回归；且
    docx 此前只扫 document.xml，页眉页脚/脚注批注的键同样时序裸奔。切块
    粒度逐格式对齐主遍（docx/xlsx/pptx 走 ooxml_text.collect_blocks，混合
    内容走 xml_text.iter_mixed_blocks），保证缓存键一致。PDF/图片/OFD/RTF
    仍走主遍原逻辑（非廉价抽取，r013 口径不变）；xlsx 数值单元格（r117，
    开关控制）与 pivotcache（单元格同文副本）不预扫。
    """
    from .textnorm import FoldedText

    low = src.lower()
    if low.endswith((".docx", ".wps", ".xlsx", ".xlsm", ".pptx",
                     ".odt", ".ods", ".odp")):
        # .wps 双态（r89）：OLE2 走 .doc 抽取，ZIP(WPS OOXML) 走 docx 抽取
        if low.endswith(".wps") and _sniff_is_ole(src):
            yield from _prescan_doc_runs(src, FoldedText)
        else:
            yield from _prescan_zip(src, low, FoldedText)
    elif low.endswith(".doc"):
        yield from _prescan_doc_runs(src, FoldedText)
    elif low.endswith((".txt", ".md")):
        with open(src, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if text.strip():
            yield FoldedText(text)
    elif low.endswith(".csv"):
        with open(src, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if text.strip():
            yield FoldedText(text)
    elif low.endswith((".db", ".sqlite", ".sqlite3")):
        pass  # SQLite 由列级脱敏处理，无纯文本预扫描
    elif low.endswith((".html", ".htm")):
        with open(src, "rb") as fh:
            data = fh.read()
        yield from _prescan_mixed_bytes(data, html=True, folded_cls=FoldedText)
    elif low.endswith(".eml"):
        with open(src, "rb") as fh:
            msg = message_from_binary_file(fh)
        yield from _prescan_mime(FoldedText, msg)
    elif low.endswith(".msg"):
        yield from _prescan_msg(src, FoldedText)
    elif low.endswith(".svg"):
        with open(src, "rb") as fh:
            data = fh.read()
        yield from _prescan_mixed_bytes(data, html=False, folded_cls=FoldedText,
                                        svg=True)
    elif low.endswith(".xml"):
        with open(src, "rb") as fh:
            data = fh.read()
        # 通用 XML：整树一块（与 xml_handler.redact_xml 的 block_tags=() 一致）
        yield from _prescan_mixed_bytes(data, html=False, folded_cls=FoldedText)


def _sniff_is_ole(src: str) -> bool:
    """读前 8 字节判断是否 OLE2 容器（与 formats._sniff_ole_or_zip 同口径）。"""
    try:
        with open(src, "rb") as fh:
            return fh.read(8)[:4] == b"\xd0\xcf\x11\xe0"
    except OSError:
        return False


def _prescan_doc_runs(src: str, folded_cls):
    """.doc / OLE .wps 预扫描：UTF-16 视图按 run 切块（r013 原逻辑）。"""
    from .formats import ole_handler as _oh
    with open(src, "rb") as fh:
        raw = fh.read()
    for text in _oh._utf16_views(raw):
        if not _oh._view_readable(text):
            continue
        for m in _oh._RUN_RE.finditer(text):
            run = m.group(0)
            if (any("一" <= ch <= "龥" for ch in run)
                    and _oh._texty_ratio(run, 0, len(run)) >= 0.50):
                yield folded_cls(run)
        break


def _prescan_zip(src: str, low: str, folded_cls):
    """ZIP 容器类预扫描：docx / wps(zip) / xlsx / pptx / odf，逐部件对齐主遍。"""
    import zipfile
    try:
        zf = zipfile.ZipFile(src)
    except Exception:
        return
    with zf:
        names = zf.namelist()
        if low.endswith((".docx", ".wps")):
            # 主遍：任意 .xml 部件过 _looks_like_wordprocessingml 即处理
            # （含页眉页脚/脚注/批注），预扫描须同口径全覆盖。
            from .formats.docx_handler import (
                BLOCK_TAGS, TEXT_TAGS, _looks_like_wordprocessingml)
            for name in names:
                if not name.lower().endswith(".xml"):
                    continue
                data = zf.read(name)
                if not _looks_like_wordprocessingml(data):
                    continue
                yield from _prescan_ooxml(data, TEXT_TAGS, BLOCK_TAGS, folded_cls)
        elif low.endswith((".xlsx", ".xlsm")):
            from .formats import xlsx_handler as _xh
            for name in names:
                nl = name.lower()
                if not nl.endswith(".xml"):
                    continue
                data = zf.read(name)
                if nl.startswith("xl/sharedstrings"):
                    yield from _prescan_ooxml(data, (_xh._T,), (_xh._SI,),
                                              folded_cls)
                elif (nl.startswith("xl/worksheets/")
                        or nl.startswith("xl/chartsheets/")):
                    yield from _prescan_sheet(data, folded_cls)
        elif low.endswith(".pptx"):
            from .formats.pptx_handler import (
                BLOCK_TAGS, TEXT_TAGS, _looks_like_presentationml)
            for name in names:
                if not name.lower().endswith(".xml"):
                    continue
                data = zf.read(name)
                if not _looks_like_presentationml(data):
                    continue
                yield from _prescan_ooxml(data, TEXT_TAGS, BLOCK_TAGS, folded_cls)
        else:  # odf：content.xml / styles.xml，混合内容按 p/h 块
            from .formats import odf_handler as _oh
            from .formats.xml_text import iter_mixed_blocks
            for name in names:
                if name.lower() not in ("content.xml", "styles.xml"):
                    continue
                data = zf.read(name)
                try:
                    root = _parse_xml(data)
                except Exception:
                    continue
                for joined in iter_mixed_blocks(
                        root, _oh.ODF_BLOCK_TAGS, _oh.ODF_SKIP_TAGS):
                    if joined.strip():
                        yield folded_cls(joined)


def _parse_xml(data: bytes):
    from lxml import etree
    parser = etree.XMLParser(remove_blank_text=False, remove_comments=False)
    return etree.fromstring(data, parser)


def _prescan_ooxml(data: bytes, text_tags, block_tags, folded_cls):
    """OOXML 部件预扫描：与 ooxml_text.process_xml 同块粒度，只读产出。"""
    from .formats.ooxml_text import collect_blocks
    try:
        root = _parse_xml(data)
    except Exception:
        return
    for els in collect_blocks(root, text_tags, block_tags):
        joined = "".join((e.text or "") for e in els)
        if joined.strip():
            yield folded_cls(joined)


def _prescan_sheet(data: bytes, folded_cls):
    """xlsx 工作表预扫描：内联块 + 公式 <f> + 字符串缓存 <v t="str">。"""
    from .formats import xlsx_handler as _xh
    from .formats.ooxml_text import collect_blocks
    try:
        root = _parse_xml(data)
    except Exception:
        return
    for els in collect_blocks(root, (_xh._T,), (_xh._IS,)):
        joined = "".join((e.text or "") for e in els)
        if joined.strip():
            yield folded_cls(joined)
    for tag in (_xh._F, "{%s}v" % _xh.S):
        for el in root.iter(tag):
            text = el.text
            if not text or not text.strip():
                continue
            if tag.endswith("}v") and el.get("t") != "str":
                continue
            yield folded_cls(text)


def _prescan_mixed_bytes(data: bytes, html: bool, folded_cls,
                         svg: bool = False):
    """混合内容（html/svg/通用xml）预扫描：与 redact_mixed_bytes 同块粒度。"""
    from .formats import html_handler as _hh
    from .formats import xml_handler as _xh2
    from .formats.xml_text import iter_mixed_blocks
    from lxml import etree
    try:
        if html:
            parser = etree.HTMLParser(encoding="utf-8")
            root = etree.fromstring(data, parser)
        else:
            root = _parse_xml(data)
    except Exception:
        return
    if svg:
        blocks = iter_mixed_blocks(root, _xh2.SVG_BLOCK_TAGS, _xh2.SVG_SKIP_TAGS)
    elif html:
        blocks = iter_mixed_blocks(root, _hh.HTML_BLOCK_TAGS, _hh.HTML_SKIP_TAGS)
    else:
        blocks = iter_mixed_blocks(root, (), ())
    for joined in blocks:
        if joined.strip():
            yield folded_cls(joined)


def _prescan_mime(folded_cls, msg):
    """EML/MSG 预扫描：头值逐个 + text/plain 整块 + text/html 混合块。"""
    from .formats.eml_handler import _EML_HEADER_TAGS
    for name in list(msg.keys()):
        if name.lower() not in _EML_HEADER_TAGS:
            continue
        val = msg.get(name, "")
        # 裸 8 位头是 Header 对象（与 eml_handler._redact_header_value 同修）
        if not isinstance(val, str):
            val = str(val)
        if val and val.strip():
            yield folded_cls(val)
    yield from _prescan_payload(folded_cls, msg)


def _prescan_payload(folded_cls, msg):
    if msg.is_multipart():
        for part in msg.get_payload():
            yield from _prescan_payload(folded_cls, part)
        return
    ctype = msg.get_content_type()
    charset = msg.get_content_charset() or "utf-8"
    raw = msg.get_payload(decode=True) or b""
    try:
        text = raw.decode(charset, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    if ctype == "text/plain":
        if text.strip():
            yield folded_cls(text)
    elif ctype == "text/html":
        yield from _prescan_mixed_bytes(text.encode("utf-8"), html=True,
                                        folded_cls=folded_cls)


def _prescan_msg(src: str, folded_cls):
    """MSG 预扫描：重建 MIME 后复用 eml 抽取（只读，不写盘）。"""
    try:
        from .formats.cfb_reader import OleFile
        from .formats.msg_handler import _build_mime
        ole = OleFile(src)
        try:
            msg = _build_mime(ole, lambda _s: None)
        finally:
            ole.close()
        yield from _prescan_mime(folded_cls, msg)
    except Exception:
        return


