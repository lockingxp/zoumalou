# -*- coding: utf-8 -*-
"""SQLite 数据库脱敏（r148 结构化数据扩展；J-0323 结构保真重写）。

遍历所有表，按列头语义识别实体类型，逐单元格脱敏；
未映射列走强结构兜底（r789 F01 同步）。读源库 → 脱敏 → 写新库——
不修改原库。

J-0323（J1025）三补：
  1. 建表改用 sqlite_master 原 DDL——类型/主键/唯一约束/外键保留
     （旧实现裸列名建表，结构全丢）；
  2. 索引/触发器/视图在数据装载**之后**重建——触发器不得在装载
     INSERT 时触发，索引后建免逐行维护；
  3. 未映射列（角色/备注类）接 _redact_cell_strong 强结构兜底——
     手机号嵌在「联系人(137...)」这类非映射列里时整列跳过会泄漏。
"""
from __future__ import annotations

import sqlite3
from typing import Callable

from ..config import RedactConfig
from ..engine import RedactionEngine
from ..mapping import MappingStore
from ._common import ensure_dest_dir
from .csv_handler import _detect_column_entity, _redact_cell, _redact_cell_strong


def _quote_ident(name: str) -> str:
    """SQLite 标识符安全引号（内嵌双引号翻倍转义）。"""
    return '"' + name.replace('"', '""') + '"'


def redact_sqlite(
    src: str,
    dst: str,
    engine: RedactionEngine,
    mapping: MappingStore,
    cfg: RedactConfig,
    log: Callable[[str], None] | None = None,
) -> tuple[int, list[str]]:
    """SQLite 数据库脱敏。返回 (替换处数, 备注列表)。"""
    notes: list[str] = []
    ensure_dest_dir(dst)

    if dst == src:
        raise ValueError("SQLite 脱敏不允许原地覆盖——脱敏产物须与原库分开保管")

    # 读源库
    conn_src = sqlite3.connect(src)
    conn_src.row_factory = sqlite3.Row
    cur_src = conn_src.cursor()

    # J-0323：表连同原 DDL 一起取（裸列名建表会丢类型/主键/约束）
    cur_src.execute(
        "SELECT name, sql FROM sqlite_master "
        "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )
    tables = [(row[0], row[1]) for row in cur_src.fetchall()]

    # 索引/触发器/视图 DDL 单独取——数据装载后重建
    cur_src.execute(
        "SELECT type, name, sql FROM sqlite_master "
        "WHERE type IN ('index', 'trigger', 'view') AND sql IS NOT NULL"
    )
    derived = [(r[0], r[1], r[2]) for r in cur_src.fetchall()]

    # 收集脱敏后的行（表名 → (原 DDL, 列名, 行列表)）
    table_data: dict[str, tuple[str, list[str], list[tuple]]] = {}
    total = 0
    fallback_total = 0

    for table, ddl in tables:
        cur_src.execute(f"PRAGMA table_info({_quote_ident(table)})")
        cols = cur_src.fetchall()
        col_names = [c[1] for c in cols]
        col_entities = [_detect_column_entity(c) for c in col_names]

        cur_src.execute(f"SELECT * FROM {_quote_ident(table)}")
        rows = cur_src.fetchall()
        new_rows: list[tuple] = []
        for row in rows:
            new_row = list(row)
            for i, val in enumerate(new_row):
                if i >= len(col_entities):
                    break
                if val is None:
                    continue
                cell_text = str(val)
                entity = col_entities[i]
                if entity is None:
                    # r789 F01 同步：未映射列强结构兜底（只扫格式驱动
                    # 类型，零误伤）；手机号嵌在非映射列时整列跳过泄漏。
                    new_text, count = _redact_cell_strong(
                        cell_text, engine, mapping, cfg)
                    if count:
                        new_row[i] = new_text
                        fallback_total += count
                        total += count
                    continue
                new_text, count = _redact_cell(
                    cell_text, engine, mapping, entity, cfg)
                if count:
                    new_row[i] = new_text
                    total += count
            new_rows.append(tuple(new_row))
        table_data[table] = (ddl, col_names, new_rows)

    conn_src.close()

    # 写目标库
    conn_dst = sqlite3.connect(dst)
    cur_dst = conn_dst.cursor()
    for table, (ddl, col_names, rows) in table_data.items():
        qtable = _quote_ident(table)
        # 目标库若预存同名表（重跑/复用路径），先删后建；同库内索引/
        # 触发器随表一起消失，视图悬空由下方 derived 重建覆盖。
        cur_dst.execute(f"DROP TABLE IF EXISTS {qtable}")
        try:
            cur_dst.execute(ddl)
        except sqlite3.DatabaseError:
            # 原 DDL 不可用（虚拟表模块缺失等）：退回裸列名建表保数据
            col_list = ", ".join(_quote_ident(c) for c in col_names)
            cur_dst.execute(f"CREATE TABLE {qtable} ({col_list})")
            notes.append(f"表 {table}：原 DDL 不可用，已退回裸列名建表")
        col_list = ", ".join(_quote_ident(c) for c in col_names)
        placeholders = ", ".join(["?"] * len(col_names))
        for row in rows:
            cur_dst.execute(
                f"INSERT INTO {qtable} ({col_list}) VALUES ({placeholders})",
                row,
            )

    # J-0323：派生对象在数据装载后创建——触发器不得在装载 INSERT 时
    # 触发（否则审计表/日志表被写入装载过程记录）；索引后建免逐行维护。
    for otype, name, sql in derived:
        try:
            cur_dst.execute(sql)
        except sqlite3.DatabaseError as exc:
            notes.append(f"{otype} {name} 重建失败：{exc}")

    conn_dst.commit()
    conn_dst.close()

    if fallback_total:
        notes.append(
            "未映射列强结构兜底：%d 处替换（角色/备注列中的强格式 PII）"
            % fallback_total)
    if derived:
        notes.append("派生对象重建：%d 个（索引/触发器/视图）" % len(derived))

    if log:
        log("SQLite 脱敏：%d 张表，%d 处替换" % (len(tables), total))
    return total, notes
