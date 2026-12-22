"""MainWindow Workers Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

Worker 生命周期与进度/完成/失败回调。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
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
    _asset_path,
    _dialog_button_row,
    _resolved_qss,
)


class MainWindowWorkersMixin:

    def _sync_page_progress_visible(self) -> None:
        """队列里确有 PDF 时才显示「PDF 逐页进度」条（r90：省一行高度）。"""
        try:
            has_pdf = any(
                str(self.list_widget.item(i).text()).lower().endswith(".pdf")
                for i in range(self.list_widget.count()))
        except Exception:
            has_pdf = False
        if has_pdf or not self.btn_run.isEnabled():
            # 运行中保持可见，避免进度条中途消失
            self.page_progress.setVisible(True)
        else:
            self.page_progress.setVisible(False)


    def _on_progress(self, done: int, total: int, name: str) -> None:
        if total > 0:
            self.progress.setValue(int(done * 100 / total))
        _el = time.time() - getattr(self, "_run_start", time.time())
        self.progress.setFormat(f"{done}/{total}  {name}  · {_el:.1f}s")


    def _on_page_progress(self, done: int, total: int, note: str) -> None:
        """r80：单 PDF 的逐页进度（仅在处理含 PDF 的输入时活动）。"""
        if total > 0:
            self.page_progress.setMaximum(total)
            self.page_progress.setValue(done)
        # 备注若含 % 会破坏 QProgressBar 格式串，先转义为 %% 占位
        safe = (note or "").replace("%", "%%")
        self.page_progress.setFormat(f"PDF 逐页 {done}/{total} · {safe}")


    def _on_done(self, report) -> None:
        self._release_worker()
        self.btn_cancel.setEnabled(False)
        self.btn_pause.setEnabled(False)
        self.btn_pause.setText("暂停")
        self.progress.setValue(100)
        self.progress.setFormat("%p%")
        self.page_progress.setValue(self.page_progress.maximum())
        self.page_progress.setFormat("PDF 逐页进度（空闲）")
        self._log("")
        self._log(report.render())
        # r354：完成后弹窗展示完整统计（原底部「处理小结」面板已取消）。
        # r442：勾选「完成后退出」时**不弹模态窗**——模态窗必须人工点确定，
        # 否则程序退出流程永远到不了（用户实测反馈）。统计已由上面的
        # report.render() 写入日志，静默收尾即可。
        if self.ck_quit_on_done.isChecked():
            self.btn_run.setEnabled(True)
            self._sync_page_progress_visible()
        else:
            try:
                QMessageBox.information(self, "脱敏完成", self._summary_text(report))
            finally:
                # r358：btn_run 在弹窗关闭后才恢复，模态期间保持禁用防重入。
                self.btn_run.setEnabled(True)
                # r359：运行结束后按队列当前内容同步进度条显隐。
                self._sync_page_progress_visible()
        self._maybe_quit_on_done()


    def _maybe_quit_on_done(self) -> None:
        """r441：勾选「完成后退出」时，主任务收尾后关闭窗口并退出应用。

        QTimer.singleShot(0) 延后到事件循环下一轮——让 finished 信号的
        deleteLater 与本次回调栈先走完，避免在信号槽里直接销毁窗口/线程
        （r356 的 0xc0000409 教训）。closeEvent 会照常守卫仍运行的线程。
        """
        if not self.ck_quit_on_done.isChecked():
            return
        self._log("已勾选「完成后退出」，程序即将关闭。")

        def _quit() -> None:
            app = QApplication.instance()
            if app is not None:
                self.close()
                app.quit()

        QTimer.singleShot(0, _quit)


    def _summary_text(self, report) -> str:
        """构建完成弹窗的统计文本（原 _show_summary，r354 改为弹窗内容）。"""
        elapsed = getattr(report, "elapsed", 0.0) or 0.0
        _mm = int(elapsed // 60)
        _ss = elapsed % 60
        _tstr = f"{elapsed:.1f} 秒" if elapsed < 60 else f"{_mm} 分 {_ss:.1f} 秒"
        total = len(getattr(report, "results", []) or [])
        ok = int(getattr(report, "ok_count", 0) or 0)
        hold = int(getattr(report, "hold", 0) or 0)
        skip = int(getattr(report, "skipped", 0) or 0)
        lines = [f"处理文件：{total} 个（成功 {ok}" +
                 (f"，隔离 {hold}" if hold else "") +
                 (f"，跳过 {skip}" if skip else "") + "）",
                 f"替换实体：{getattr(report, 'replaced_total', 0)} 处 ｜ 耗时：{_tstr}"]
        if getattr(report, "stats", None):
            top = sorted(report.stats.items(), key=lambda kv: -kv[1])[:6]
            parts = [f"{ENTITY_LABELS.get(t, t)} {n}" for t, n in top]
            lines.append("类型分布：" + "，".join(parts))
        if getattr(report, "mapping_files", None):
            lines.append(f"映射表：{len(report.mapping_files)} 个（请本机妥善保管）")
        else:
            lines.append("映射表：未生成（默认，产物不可还原）")
        # r450：未脱敏扫描页数（分片路径经 root_stats 回传）——必须让用户在
        # 完成弹窗里看到「产物含未脱敏扫描页、禁止外发」。
        _su = int(getattr(report, "scan_unredacted", 0) or 0)
        if _su:
            lines.append(f"⚠ 警告：{_su} 页扫描页未脱敏（原页含未脱敏信息已保留，"
                         f"产物禁止外发，需人工处理）")
        return "\n".join(lines)


    def _on_failed(self, tb: str) -> None:
        self._release_worker()
        self.btn_cancel.setEnabled(False)
        self.btn_pause.setEnabled(False)
        self.btn_pause.setText("暂停")
        self._log(tb)
        # r442：勾选自动退出时不弹出错模态窗（会挡住退出），异常已在日志。
        if self.ck_quit_on_done.isChecked():
            self.btn_run.setEnabled(True)
        else:
            try:
                QMessageBox.critical(self, "出错", "处理过程中出现异常，详见日志。")
            finally:
                self.btn_run.setEnabled(True)
        # r441：失败也算「运行完毕」，勾选后同样退出（日志已写明异常）。
        self._maybe_quit_on_done()

    # ------------------------------------------------------------ r356：线程安全回收


    def _release_worker(self) -> None:
        """r356：业务完成/失败回调里只断开「当前任务」引用，不碰 QThread 对象。

        为什么不能 self._worker = None：finishedWith.emit() 是在 Worker.run()
        内发出的 queued 信号，GUI 线程执行本槽时工作线程可能还没从 run() 返回。
        PySide6 对无 parent 的 QObject 按 Python 引用计数析构，引用归零会当场
        delete 仍在运行的 QThread → Qt qFatal → 0xc0000409（2026-11-17 实证）。
        真正的对象回收统一交给 _on_worker_finished（QThread.finished 在 run()
        返回后才发出，此时线程已结束，deleteLater 安全）。
        """
        self._worker = None
        self._pause_flag = None


    def _release_review_worker(self) -> None:
        """r436：复核页 Worker 的完成/失败回调里断开引用（同 _release_worker
        的析构时序理由，只是操作独立的 _review_worker 槽）。"""
        self._review_worker = None


    def _on_worker_finished(self) -> None:
        """QThread.finished 槽：线程已结束，此刻才允许安排对象析构。"""
        w = self.sender()
        if w is None:
            return
        try:
            self._retired_workers.remove(w)
        except ValueError:
            pass
        # deleteLater 排到事件循环尾部，确保不会与仍在执行的相关槽重入。
        w.deleteLater()
