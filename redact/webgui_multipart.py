# -*- coding: utf-8 -*-
"""multipart 解析与 zip 打包族（J-0321 上帝文件拆分，自 webgui.py 下沉）。

自包含块：7 个函数，仅依赖标准库 + typing，不依赖 webgui.py 模块级状态；
webgui.py 门面 re-export 全部符号，保持 redact.webgui.<旧名> 引用路径不变。
行为逐字等价由 fast/全量回归锁定。
"""
from __future__ import annotations

import io
import os
import re
import zipfile
from typing import List, Optional, Tuple


def _zip_dir(dir_path: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, fnames in os.walk(dir_path):
            for fn in fnames:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, dir_path)
                zf.write(full, rel)
    return buf.getvalue()


def _zip_by_suffix(dir_path: str, suffix: str) -> bytes:
    """打包文件名中包含 suffix 的文件（用于还原产物 <名>_还原<ext>）。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, fnames in os.walk(dir_path):
            for fn in fnames:
                base = os.path.splitext(fn)[0]
                if suffix in base:
                    full = os.path.join(root, fn)
                    zf.write(full, os.path.relpath(full, dir_path))
    return buf.getvalue()


def _parse_multipart(raw: bytes, boundary: bytes) -> List[Tuple[Optional[str], Optional[str], bytes]]:
    """极简 multipart/form-data 解析，返回 (name, filename, content)。"""
    parts: List[Tuple[Optional[str], Optional[str], bytes]] = []
    delim = b"--" + boundary
    for seg in raw.split(delim):
        if seg in (b"", b"--", b"\r\n--"):
            continue
        if seg.startswith(b"\r\n"):
            seg = seg[2:]
        if b"\r\n\r\n" not in seg:
            continue
        head, _, body = seg.partition(b"\r\n\r\n")
        if body.endswith(b"\r\n"):
            body = body[:-2]
        name = filename = None
        for line in head.split(b"\r\n"):
            low = line.lower()
            if b"content-disposition" in low:
                try:
                    cd = line.decode("utf-8", "ignore")
                except Exception:
                    cd = line.decode("latin-1", "ignore")
                m = re.search(r'name="([^"]*)"', cd)
                if m:
                    name = m.group(1)
                m = re.search(r'filename="([^"]*)"', cd)
                if m:
                    filename = m.group(1)
        parts.append((name, filename, body))
    return parts


def _relative_path_from_part(name: Optional[str], filename: str, body: bytes) -> str:
    """webkitdirectory 上传时，filename 字段可能含相对路径；否则取基名。
    并做路径穿越防护（去掉前导 / 、把 .. 替换为 _）。

    r416：盘符/UNC 逃逸防护。原实现只挡前导 `/` 与 `..`——filename 形如
    "C:/Users/x/evil.exe" 时 rel 保留盘符，os.path.join(in_dir, rel) 在
    Windows 遇带盘符参数直接返回绝对路径 → 任意路径写。修法：剥掉盘符
    前缀（"C:"）与 UNC 前缀，保留其余相对层级（webkitdirectory 的目录
    结构功能不受影响）；落盘位置恒在 in_dir 内。
    """
    if filename and ("/" in filename or "\\" in filename):
        rel = filename.replace("\\", "/")
        # 剥盘符（"C:"）与 UNC（"//server/share"）前缀，其余层级保留
        if len(rel) >= 2 and rel[1] == ":":
            rel = rel[2:]
        rel = rel.lstrip("/")
    else:
        rel = os.path.basename(filename or (name or "file"))
        rel = rel.lstrip("/")
    rel = rel.replace("..", "_").replace(":", "_")
    return rel or "file"


