"""MainWindow Restore Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

还原执行与 AI 还原对话框。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
"""
# ruff: noqa: F401 —— 拆分搬迁文件，import 面按 gui.py 原样保留
from __future__ import annotations


import os
import sys
import threading
import time
import traceback
from typing import Callable, List, Optional

from PySide6.QtCore import Qt, QThread, QMimeData, Signal, QTimer, QObject, QPoint, QRect, QSettings
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QImage, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,   # r340：高级选项复核双阈值用到，此前漏导入致按钮点击 NameError
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QRubberBand,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .config import ENTITY_LABELS, RedactConfig
from . import pipeline
from . import __version__ as _PKG_VERSION

from .gui_common import (  # noqa: F401
    DropListWidget,
    SelectionMarkDialog,
    Worker,
    _PageCanvas,
    _QSS_HINT,
    _QSS_OK,
    _asset_path,
    _dialog_button_row,
    _resolved_qss,
)


class MainWindowRestoreMixin:

    def _restore(self) -> None:
        raw = self.ed_restore_inputs.text().strip()
        mapping = self.ed_restore_map.text().strip()
        if not raw or not mapping:
            QMessageBox.information(self, "提示", "请填写待还原路径与映射表路径")
            return
        if self._worker is not None:
            return
        inputs = [p.strip() for p in raw.replace(";", "|").split("|") if p.strip()]
        cfg = RedactConfig(password=self.ed_restore_pwd.text())
        # r409：run_restore 逐文件解密+回写，主线程跑会冻结 UI——迁 Worker。
        self.btn_restore.setEnabled(False)

        def fn(log, progress, cancel, page_progress=None):
            return pipeline.run_restore(inputs, cfg, mapping, log=log)

        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self.restore_log.append)
        w.finishedWith.connect(self._restore_done)
        w.failed.connect(self._restore_failed)
        self._worker = w
        self._retired_workers.append(w)
        w.start()


    def _restore_done(self, report) -> None:
        self._release_worker()
        self.restore_log.append("")
        self.restore_log.append(report.render())
        QMessageBox.information(self, "完成", "还原结束，详见日志。")
        self.btn_restore.setEnabled(True)


    def _restore_failed(self, tb: str) -> None:
        self._release_worker()
        self.restore_log.append(tb)
        last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
        QMessageBox.critical(self, "出错", last)
        self.btn_restore.setEnabled(True)


    def _open_ai_restore_dialog(self) -> None:
        """r336 / Z-0044：AI 回稿回填对话框。

        把 AI（Kimi/DeepSeek/ChatGPT 等）返回的含假名文本，用产生该批假名的
        映射表换回原文。纯本地纯内存：不写盘、不联网、不改映射表。默认带出
        还原页已填的映射表路径与密码，用户可独立修改。
        r334 后假名批次间随机——必须用对的映射表，UI 明确告知此约束。
        """
        from .mapping import MappingStore, restore_ai_text

        dlg = QDialog(self)
        dlg.setWindowTitle("AI 回稿回填（本地 · 不联网）")
        dlg.resize(680, 520)
        v = QVBoxLayout(dlg)
        hint = QLabel(
            "把 AI 返回的含假名文本粘到下方，点「回填」换回原文。\n"
            "· 必须用产生这批假名的同一张映射表（假名按批次随机，跨批次不通用）；\n"
            "· 全程本地内存处理：不写盘、不联网、不改动映射表；\n"
            "· 回填结果请人工复核后再使用。")
        hint.setWordWrap(True)
        hint.setStyleSheet(_QSS_HINT)
        v.addWidget(hint)

        f = QFormLayout()
        ed_map = QLineEdit(self.ed_restore_map.text().strip())
        ed_pwd = QLineEdit(self.ed_restore_pwd.text())
        ed_pwd.setEchoMode(QLineEdit.Password)
        row_map = QHBoxLayout()
        b_pick = QPushButton("选择…")

        def pick() -> None:
            p, _ = QFileDialog.getOpenFileName(
                dlg, "选择映射表", filter="映射表 (*.map);;所有文件 (*.*)")
            if p:
                ed_map.setText(p)
        b_pick.clicked.connect(pick)
        row_map.addWidget(ed_map, 1)
        row_map.addWidget(b_pick)
        f.addRow("映射表：", row_map)
        f.addRow("密码：", ed_pwd)
        v.addLayout(f)

        v.addWidget(QLabel("AI 回稿文本（含假名）："))
        te_in = QTextEdit()
        te_in.setPlaceholderText("在此粘贴 AI 返回的文本，例如：当事人A 于 2026年…向 机构001 提交…")
        v.addWidget(te_in, 1)
        btn_run = QPushButton("回填为原文")
        v.addWidget(btn_run)
        v.addWidget(QLabel("回填结果："))
        te_out = QTextEdit()
        te_out.setReadOnly(True)
        v.addWidget(te_out, 1)
        status = QLabel("")
        status.setWordWrap(True)
        v.addWidget(status)

        def do_restore() -> None:
            map_path = ed_map.text().strip()
            raw = te_in.toPlainText()
            if not map_path or not os.path.isfile(map_path):
                QMessageBox.information(dlg, "提示", "请先选择有效的映射表文件。")
                return
            if not raw.strip():
                QMessageBox.information(dlg, "提示", "请先粘贴 AI 回稿文本。")
                return
            # r006（r408 红线收尾）：MappingStore.load 要做 PBKDF2 密钥
            # 派生 + 全表解密，restore_ai_text 全文多趟替换——主线程跑会
            # 冻结对话框。迁 Worker（与剪贴板/审计同款）；快照参数在主
            # 线程取，结果经信号回主线程更新 UI。
            if getattr(dlg, "_working", False):
                return
            pwd_snap = ed_pwd.text()
            dlg._working = True
            btn_run.setEnabled(False)
            status.setText("回填中…")
            status.setStyleSheet(_QSS_HINT)

            def fn(log, progress, cancel, page_progress=None):
                store = MappingStore.load(map_path, pwd_snap)
                result, count = restore_ai_text(raw, store)
                # J-0282：回填后即时校验（假名残留检测 + 覆盖统计，零明文）。
                from .restore_verify import verify_restore

                vr = verify_restore(raw, result, store)
                return result, count, vr

            def _on_done(res) -> None:
                result, count, vr = res
                te_out.setPlainText(result)
                msg = "已回填 %d 处；结果仅在内存，未写盘、未联网，请人工复核。" % count
                if vr.matched:
                    msg += "\n还原校验：机会 %d，已还原 %d，残留 %d" % (
                        vr.opportunities, vr.restored, vr.leftover)
                if vr.leftover > 0:
                    msg += "\n⚠ 有假名残留，回填不完整：请确认使用的是产生这批假名的同一张映射表。"
                    status.setText(msg)
                    status.setStyleSheet("color:#ff7b7b;font-size:11px;")
                else:
                    status.setText(msg)
                    status.setStyleSheet(_QSS_OK)
                self._log(f"AI 回稿回填：{count} 处（映射表 {os.path.basename(map_path)}）")
                dlg._working = False
                btn_run.setEnabled(True)

            def _on_failed(tb: str) -> None:
                last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
                status.setText("回填失败：%s" % last)
                status.setStyleSheet("color:#ff7b7b;font-size:11px;")
                self._log(f"AI 回稿回填失败：{last}")
                dlg._working = False
                btn_run.setEnabled(True)

            w = Worker(fn, self)
            w.finished.connect(self._on_worker_finished)
            self._retired_workers.append(w)
            w.finishedWith.connect(_on_done)
            w.failed.connect(_on_failed)
            w.start()

        btn_run.clicked.connect(do_restore)
        dlg.exec_()


# ---------------------------------------------------------------- 入口
