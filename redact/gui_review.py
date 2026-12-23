"""MainWindow Review Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

复核页（人工复核/AI 辅助/批次应用/进度恢复）。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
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


class MainWindowReviewMixin:

    def _open_review_tools(self) -> None:
        """打开复核工具弹窗（AI 建议 / 批量撤销 / 进度 / 补录）。"""
        self._review_tool_dlg.exec()


    def _reparent_review_boxes(self, compact: bool) -> None:
        """在精简/完整模式间搬运四个低频区块，控件实例与状态全程不变。"""
        lay = getattr(self, "_review_layout", None)
        if lay is None:
            return
        boxes = (self._review_box_ai, self._review_box_batch,
                 self._review_box_progress, self._review_box_manual)
        if compact:
            host_lay = self._review_tool_layout
            for b in boxes:
                if b.parent() is self._review_root:
                    b.setParent(None)
                if b.parent() is not self._review_tool_host:
                    host_lay.addWidget(b)
        else:
            for b in boxes:
                if b.parent() is self._review_tool_host:
                    b.setParent(None)
                if b.parent() is self._review_root:
                    lay.removeWidget(b)
            lay.addWidget(self._review_box_ai)
            lay.addWidget(self._review_box_batch)
            lay.addWidget(self._review_box_progress)
            lay.addWidget(self._review_box_manual)


    def _pick_review_map(self) -> None:
        p, _ = QFileDialog.getOpenFileName(
            self, "选择脱敏映射表", filter="映射表 (*.map);;所有文件 (*.*)")
        if p:
            self.ed_review_map.setText(p)


    def _pick_review_source_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "选择源文件夹")
        if d:
            self.ed_review_source.setText(d)


    def _pick_review_source_file(self) -> None:
        p, _ = QFileDialog.getOpenFileName(
            self, "选择源文件",
            filter=("文档 (*.doc *.docx *.wps *.pdf *.xlsx *.xlsm *.txt *.md *.csv "
                    "*.ofd *.rtf *.pptx *.odt *.ods *.odp *.html *.htm *.eml "
                    "*.svg *.xml *.gif *.db *.sqlite *.sqlite3);;所有文件 (*.*)"))
        if p:
            self.ed_review_source.setText(p)


    def _review_log(self, msg: str) -> None:
        self.review_log.append(msg)


    def _review_load(self) -> None:
        from . import review as review_mod

        map_path = self.ed_review_map.text().strip()
        if not map_path or not os.path.isfile(map_path):
            QMessageBox.information(self, "提示", "请先选择有效的脱敏映射表 .map")
            return
        if self._review_worker is not None:
            return
        # r436（r408 红线 P1）：load_review_pairs 解密+解析整张映射表，
        # 大表（数千条）主线程跑会冻结 UI——迁 Worker；表格装配留在主线程回调。
        self.btn_review_load.setEnabled(False)
        self._review_log("正在载入映射表…")
        pwd = self.ed_review_pwd.text()

        def fn(log, progress, cancel, page_progress=None):
            pairs = review_mod.load_review_pairs(map_path, pwd)
            # Z-0232：灰区待确认登记随表载入（旧版表 -> 空列表）
            pending = review_mod.load_pending_entries(map_path, pwd)
            return pairs, pending

        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self._review_log)
        w.finishedWith.connect(self._review_load_done)
        w.failed.connect(self._review_load_failed)
        self._review_worker = w
        self._retired_workers.append(w)
        w.start()


    def _review_load_done(self, result) -> None:
        from . import review_enhance

        self._release_review_worker()
        self.btn_review_load.setEnabled(True)
        if isinstance(result, tuple):
            pairs, pending = result
        else:  # 兼容旧信号签名（仅 pairs）
            pairs, pending = result, []
        if not pairs and not pending:
            QMessageBox.information(self, "提示", "该映射表没有可复核条目。")
            return
        self.review_pairs = pairs
        self.review_manuals = []
        # Z-0232：待确认组数据与渲染（entries 缺失判定 hold/flag 形态）
        self._pending_entries = set(
            (p.type, p.original) for p in pairs)
        self.review_pending = list(pending)
        self._review_pending_render()
        # r149：每次载入新映射表，清空上轮 AI 建议（AI 仅辅助，不跨案卷残留）。
        self.review_ai_suggestions = {}
        self.btn_review_ai_apply.setEnabled(False)
        self._review_manual_render()
        self.review_history = review_enhance.ReviewHistory()
        self._review_build_table_body(pairs)
        self.review_history.push(self.review_history.snapshot(self._review_decisions()))
        self._review_sync_history_buttons()
        self._review_log(
            "已载入 %d 条；类型分布：" % len(pairs)
            + "，".join("%s %d" % (ENTITY_LABELS.get(t, t), n)
                        for t, n in getattr(self, "_review_table_counts", {}).items()))


    def _review_build_table_body(self, pairs) -> None:
        """按 pairs 顺序重建复核表格行体（J-0258 排序/撤销共用）。

        条目携带当前决策（decision/custom_pseudonym），重建即还原界面；
        guard 抑制程序化改动重复入撤销栈。AI 建议列单独渲染。
        """
        from .review import ReviewDecision

        counts: dict = {}
        self._review_guard = True
        try:
            self.review_table.setRowCount(len(pairs))
            self.review_rows = []
            for i, p in enumerate(pairs):
                counts[p.type] = counts.get(p.type, 0) + 1
                self.review_table.setItem(
                    i, 0, QTableWidgetItem(ENTITY_LABELS.get(p.type, p.type)))
                self.review_table.setItem(i, 1, QTableWidgetItem(p.original))
                self.review_table.setItem(i, 2, QTableWidgetItem(p.pseudonym))
                combo = QComboBox()
                combo.addItem("保留", ReviewDecision.KEEP)
                combo.addItem("授权回填（恢复原文）", ReviewDecision.RESTORE)
                combo.addItem("修改假名", ReviewDecision.CUSTOM)
                cur = combo.findData(p.decision)
                combo.setCurrentIndex(cur if cur >= 0 else 0)
                custom = QLineEdit()
                custom.setEnabled(p.decision == ReviewDecision.CUSTOM)
                custom.setText(p.custom_pseudonym
                               if p.decision == ReviewDecision.CUSTOM else "")
                custom.setPlaceholderText("选「修改假名」后填写")
                combo.currentIndexChanged.connect(
                    lambda idx_, c=custom, cb=combo: c.setEnabled(
                        cb.itemData(idx_) == ReviewDecision.CUSTOM))
                # r131：用户改动入撤销栈；程序化恢复时用 _review_guard 抑制。
                # 用无参 lambda 包装，避免 currentIndexChanged(int) 的参数传到槽。
                combo.currentIndexChanged.connect(lambda *_: self._review_on_edit())
                custom.editingFinished.connect(lambda: self._review_on_edit())
                self.review_table.setCellWidget(i, 3, combo)
                self.review_table.setCellWidget(i, 4, custom)
                self.review_rows.append((combo, custom))
        finally:
            self._review_guard = False
        self._review_render_ai_column()
        self._review_table_counts = counts


    def _review_render_ai_column(self) -> None:
        """把 self.review_ai_suggestions（按行键）渲染进「AI 建议」列。

        J-0258：排序会重排行序，建议字典随置换同步重键后调用本方法重画。
        """
        from .review_ai import LEVEL_WARN

        sug = getattr(self, "review_ai_suggestions", {}) or {}
        for i in range(len(self.review_pairs)):
            s = sug.get(i)
            if s is None:
                # 与原同步版一致：无建议行写「—」占位，保持表格列对齐。
                self.review_table.setItem(i, 5, QTableWidgetItem("—"))
                continue
            item = QTableWidgetItem(s.render())
            item.setToolTip(s.detail)
            if s.level == LEVEL_WARN:
                item.setForeground(Qt.red)
            self.review_table.setItem(i, 5, item)


    def _review_load_failed(self, tb: str) -> None:
        self._release_review_worker()
        self.btn_review_load.setEnabled(True)
        last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
        self._review_log("载入失败：%s" % last)
        QMessageBox.critical(self, "载入失败", last)


    def _review_all_keep(self) -> None:
        for combo, _ in self.review_rows:
            combo.setCurrentIndex(0)


    def _review_sort_by_risk(self) -> None:
        """J-0258：按风险分降序重排复核列表（高风险优先，不改任何决策）。"""
        from . import review_risk

        if not self.review_pairs:
            QMessageBox.information(self, "提示", "请先载入映射表。")
            return
        decisions = self._review_decisions()
        ordered = review_risk.sort_by_risk(decisions)
        if [id(p) for p in ordered] == [id(p) for p in decisions]:
            self._review_log("当前顺序已是风险降序，无需重排。")
            return
        # 新索引 -> 旧索引 的置换：AI 建议列与撤销栈同步重排，保持行对齐
        # （撤销栈快照按位置存决策，排序不同步会让 undo 改错行）。
        index_of = {id(p): i for i, p in enumerate(decisions)}
        perm = [index_of[id(p)] for p in ordered]
        sug = getattr(self, "review_ai_suggestions", {}) or {}
        if sug:
            self.review_ai_suggestions = {new_i: sug[old_i]
                                          for new_i, old_i in enumerate(perm)
                                          if old_i in sug}
        if self.review_history is not None:
            self.review_history.reorder(perm)
        self.review_pairs = ordered
        self._review_build_table_body(ordered)
        self._review_log("已按风险降序排序（高风险优先）；决策与 AI 建议未改变，撤销栈已同步。")


    def _review_auto_approve(self) -> None:
        """J-0258：标出低风险保留项（无需逐条确认），聚焦高风险待决条目。"""
        from . import review_risk

        if not self.review_pairs:
            QMessageBox.information(self, "提示", "请先载入映射表。")
            return
        decisions = self._review_decisions()
        approved, pending = review_risk.auto_approve(decisions)
        # J-0290：三区计数（auto_pass/抽查/人工），只做展示不改决策口径。
        zones = {"auto_pass": 0, "spot_check": 0, "manual": 0}
        for p in decisions:
            zones[review_risk.risk_zone(p)] = \
                zones.get(review_risk.risk_zone(p), 0) + 1
        self._review_log(
            "自动批准：%d 条低风险保留项可保持默认（阈值 %.2f）；%d 条需人工逐条确认"
            "（证件/人名等直接标识符与回填/改名决策永不自动批准）。"
            "三区分布：自动通过 %d / 抽查 %d / 人工 %d。"
            % (len(approved), review_risk.AUTO_APPROVE_THRESHOLD, len(pending),
               zones["auto_pass"], zones["spot_check"], zones["manual"]))
        if pending:
            index_of = {id(p): i for i, p in enumerate(decisions)}
            row = index_of[id(pending[0])]
            self.review_table.selectRow(row)
            self.review_table.scrollTo(self.review_table.currentIndex())

    # ---------------- r149 路线 C：AI 辅助复核（本地模型，绝不自动套用） ----------------


    def _review_ai_gen(self) -> None:
        """生成 AI 辅助建议（路线 C）：纯本地规则 + 可选 jieba 分词，绝不自动套用决策。"""
        from . import review_ai

        if not self.review_pairs:
            QMessageBox.information(self, "提示", "请先载入映射表。")
            return
        if not self.cb_review_ai.isChecked():
            QMessageBox.information(self, "提示", "请先勾选「启用 AI 辅助建议」。")
            return
        if self._review_worker is not None:
            return
        # r436（r408 红线 P1）：suggest 逐条跑（thulac 分词 + 规则），
        # 数千条主线程跑会冻结 UI——整循环迁 Worker；表格装配留主线程回调。
        use_thulac = self.cb_review_ai_thulac.isChecked()
        pairs = list(self.review_pairs)
        self.btn_review_ai_gen.setEnabled(False)
        self._review_log("正在生成 AI 建议…")

        def fn(log, progress, cancel, page_progress=None):
            from .review_ai import LEVEL_WARN, ReviewSuggestion

            suggestions: dict = {}
            for i, p in enumerate(pairs):
                if cancel():
                    break
                try:
                    s = review_ai.suggest(p, enabled=True, use_thulac=use_thulac)
                except Exception as exc:
                    s = ReviewSuggestion(LEVEL_WARN, "建议生成失败", str(exc)[:120], None)
                if s is not None:
                    suggestions[i] = s
                if i % 200 == 199:
                    log("已分析 %d / %d 条…" % (i + 1, len(pairs)))
            return suggestions

        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self._review_log)
        w.finishedWith.connect(self._review_ai_gen_done)
        w.failed.connect(self._review_ai_gen_failed)
        self._review_worker = w
        self._retired_workers.append(w)
        w.start()


    def _review_ai_gen_done(self, suggestions) -> None:
        self._release_review_worker()
        self.btn_review_ai_gen.setEnabled(True)
        self.review_ai_suggestions = suggestions or {}
        self._review_render_ai_column()
        self.btn_review_ai_apply.setEnabled(bool(self.review_ai_suggestions))
        self._review_log("AI 建议已生成：%d / %d 条有提示（仅辅助，未套用任何决策）。"
                         % (len(self.review_ai_suggestions), len(self.review_pairs)))


    def _review_ai_gen_failed(self, tb: str) -> None:
        self._release_review_worker()
        self.btn_review_ai_gen.setEnabled(True)
        last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
        self._review_log("AI 建议生成失败：%s" % last)
        QMessageBox.critical(self, "AI 建议生成失败", last)


    def _review_ai_apply(self) -> None:
        """采纳选中行的 AI 建议：仅当用户显式点击才套用 recommended 决策。"""

        sug = getattr(self, "review_ai_suggestions", {}) or {}
        if not sug:
            QMessageBox.information(self, "提示", "请先「生成 AI 建议」。")
            return
        rows = sorted({ix.row() for ix in self.review_table.selectedIndexes()})
        if not rows:
            QMessageBox.information(
                self, "提示",
                "请先在表格中选中要采纳建议的行（可按 Ctrl / Shift 多选）。")
            return
        applied = 0
        self._review_guard = True
        try:
            for i in rows:
                s = sug.get(i)
                if not s or not s.recommended:
                    continue
                if i >= len(self.review_rows):
                    continue
                combo, _custom = self.review_rows[i]
                idx = combo.findData(s.recommended)
                if idx >= 0:
                    combo.setCurrentIndex(idx)
                applied += 1
        finally:
            self._review_guard = False
        if applied:
            self.review_history.push(
                self.review_history.snapshot(self._review_decisions()))
            self._review_sync_history_buttons()
            self._review_log("已采纳 %d 行 AI 建议（决策已套用，请人工复核确认）。" % applied)

    # ---------------- r131：批量同代号 / 撤销栈 / 复核进度 ----------------


    def _review_apply_pairs(self, pairs) -> None:
        """把决策列表写回表格控件；guard 抑制程序化改动重复入栈。"""
        from .review import ReviewDecision

        self._review_guard = True
        try:
            for p, (combo, custom) in zip(pairs, self.review_rows):
                idx = combo.findData(p.decision)
                if idx >= 0:
                    combo.setCurrentIndex(idx)
                custom.setText(p.custom_pseudonym
                               if p.decision == ReviewDecision.CUSTOM else "")
                custom.setEnabled(p.decision == ReviewDecision.CUSTOM)
        finally:
            self._review_guard = False


    def _review_sync_history_buttons(self) -> None:
        h = self.review_history
        self.btn_review_undo.setEnabled(bool(h and h.can_undo))
        self.btn_review_redo.setEnabled(bool(h and h.can_redo))


    def _review_on_edit(self) -> None:
        """用户改动一个决策后压栈（程序化恢复期间跳过）。"""
        if self._review_guard or self.review_history is None or not self.review_pairs:
            return
        self.review_history.push(self.review_history.snapshot(self._review_decisions()))
        self._review_sync_history_buttons()


    def eventFilter(self, obj, event):
        """J-0290：复核表格键盘优先 triage（A=保留假名 R=回填原文 Z=预览）。

        只拦截 review_table 自身的按键（表格有焦点时）；输入框/下拉的
        打字与选择不受影响。方向键导航交回 Qt 默认处理。
        """
        from PySide6.QtCore import QEvent

        if obj is self.review_table and event.type() == QEvent.KeyPress:
            key = event.key()
            if key == Qt.Key_A:
                self._review_keyboard_decide("keep")
                return True
            if key == Qt.Key_R:
                self._review_keyboard_decide("restore")
                return True
            if key == Qt.Key_Z:
                self._review_preview_current()
                return True
        return super().eventFilter(obj, event)


    def _review_keyboard_decide(self, action: str) -> None:
        """单键裁决当前行并自动前进到下一行（J-0290）。

        经 combo.setCurrentIndex 改决策——自然触发 _review_on_edit 入撤销栈，
        与鼠标操作完全同路径；已是目标决策时不产生重复栈帧。
        """
        from .review import ReviewDecision

        if not self.review_rows:
            return
        row = self.review_table.currentRow()
        if row < 0 or row >= len(self.review_rows):
            return
        combo, _custom = self.review_rows[row]
        want = (ReviewDecision.KEEP if action == "keep"
                else ReviewDecision.RESTORE)
        idx = combo.findData(want)
        if idx >= 0 and idx != combo.currentIndex():
            combo.setCurrentIndex(idx)
        nxt = row + 1
        if nxt < self.review_table.rowCount():
            self.review_table.selectRow(nxt)
            self.review_table.setCurrentCell(nxt, 1)


    def _review_preview_current(self) -> None:
        """Z 键：当前行候选详情预览（原文/假名/风险分/三区/决策）。"""
        from .review import ReviewDecision
        from .review_risk import risk_zone, span_risk

        if not self.review_pairs:
            return
        row = self.review_table.currentRow()
        if row < 0 or row >= len(self.review_pairs):
            return
        p = self.review_pairs[row]
        combo, custom = self.review_rows[row]
        dec = combo.currentData()
        dec_name = {ReviewDecision.KEEP: "保留假名",
                    ReviewDecision.RESTORE: "授权回填",
                    ReviewDecision.CUSTOM: "修改假名"}.get(dec, str(dec))
        if dec == ReviewDecision.CUSTOM and custom.text().strip():
            dec_name += "（%s）" % custom.text().strip()
        zone = {"auto_pass": "自动通过区", "spot_check": "抽查区",
                "manual": "人工区"}.get(risk_zone(p), risk_zone(p))
        QMessageBox.information(
            self, "候选预览（Z）",
            "类型：%s\n原文：%s\n默认假名：%s\n风险分：%.2f（%s）\n当前决策：%s"
            % (ENTITY_LABELS.get(p.type, p.type), p.original, p.pseudonym,
               span_risk(p), zone, dec_name))


    def _review_batch_apply(self) -> None:
        from . import review_enhance
        from .review import ReviewDecision

        if not self.review_pairs:
            QMessageBox.information(self, "提示", "请先载入映射表。")
            return
        rows = sorted({ix.row() for ix in self.review_table.selectedIndexes()})
        if not rows:
            QMessageBox.information(self, "提示", "请先在表格中选中要设置的行（可按 Ctrl / Shift 多选）。")
            return
        alias = self.ed_batch_alias.text().strip()
        try:
            out = review_enhance.apply_batch_pseudonym(
                self._review_decisions(), rows, alias)
        except ValueError as exc:
            QMessageBox.information(self, "提示", str(exc))
            return
        self._review_apply_pairs(out)
        self.review_history.push(self.review_history.snapshot(out))
        self._review_sync_history_buttons()
        self._review_log(f"批量同代号：{len(rows)} 条设为「{alias}」"
                         f"（{ReviewDecision.CUSTOM} 决策）。")


    def _review_undo(self) -> None:
        if self.review_history is None:
            return
        state = self.review_history.undo()
        if state is None:
            return
        self._review_apply_pairs(self.review_history.apply(self._review_decisions(), state))
        self._review_sync_history_buttons()
        self._review_log("已撤销上一步决策改动。")


    def _review_redo(self) -> None:
        if self.review_history is None:
            return
        state = self.review_history.redo()
        if state is None:
            return
        self._review_apply_pairs(self.review_history.apply(self._review_decisions(), state))
        self._review_sync_history_buttons()
        self._review_log("已重做决策改动。")


    def _review_progress_toggled(self, on: bool) -> None:
        self.btn_review_progress_save.setEnabled(on)
        self.btn_review_progress_restore.setEnabled(on)


    def _review_map_bytes(self) -> bytes:
        """读取映射表原始字节，用于进度文件指纹（不解析、不解密、不落盘）。"""
        path = self.ed_review_map.text().strip()
        if not path or not os.path.isfile(path):
            raise OSError("映射表路径无效")
        with open(path, "rb") as fh:
            return fh.read()


    def _review_progress_save(self) -> None:
        from . import review_enhance

        if not self.cb_review_progress.isChecked() or not self.review_pairs:
            return
        default = review_enhance.progress_path_for(self.ed_review_map.text().strip())
        path, _ = QFileDialog.getSaveFileName(
            self, "保存复核进度", default, filter="复核进度 (*.review.json)")
        if not path:
            return
        try:
            review_enhance.save_review_progress(
                path, self._review_map_bytes(), self._review_decisions(),
                len(self.review_manuals), enabled=True)
        except (review_enhance.ReviewProgressError, OSError) as exc:
            QMessageBox.critical(self, "保存失败", str(exc))
            return
        self._review_log(f"复核进度已保存：{path}（仅决策，不含原文；补录项需重新录入）。")


    def _review_progress_restore(self) -> None:
        from . import review_enhance

        if not self.cb_review_progress.isChecked() or not self.review_pairs:
            return
        default = review_enhance.progress_path_for(self.ed_review_map.text().strip())
        path, _ = QFileDialog.getOpenFileName(
            self, "恢复复核进度", os.path.dirname(default),
            filter="复核进度 (*.review.json *.json);;所有文件 (*.*)")
        if not path:
            return
        try:
            out, unmatched = review_enhance.restore_review_progress(
                path, self._review_map_bytes(), self._review_pairs_for_restore(),
                enabled=True)
        except (review_enhance.ReviewProgressError, OSError) as exc:
            QMessageBox.critical(self, "恢复失败", str(exc))
            return
        self._review_apply_pairs(out)
        self.review_history.push(self.review_history.snapshot(out))
        self._review_sync_history_buttons()
        self._review_log(f"已恢复复核进度：{len(out)} 条决策"
                         + (f"，{unmatched} 条未匹配保持默认" if unmatched else "")
                         + "；人工补录项不随进度保存，需重新录入。")


    def _review_pairs_for_restore(self):
        """恢复时用的基底：仅类型/原文/默认假名，不含当前决策。"""
        from . import review as review_mod
        return [review_mod.ReviewPair(type=p.type, original=p.original,
                                     pseudonym=p.pseudonym)
                for p in self.review_pairs]

    # ---------------- Z-0232：待确认组 ----------------
    def _review_pending_render(self) -> None:
        """待确认组列表渲染；entries 有键 = flag（已替换），无键 = hold（未替换）。"""
        if not hasattr(self, "pending_list"):
            return
        self.pending_list.clear()
        for p in getattr(self, "review_pending", []):
            if p.get("status") != "pending":
                continue
            from .config import ENTITY_LABELS
            lab = ENTITY_LABELS.get(p["type"], p["type"])
            src = "NER" if p.get("source") == "ner" else "规则"
            flag = "已替换" if (p["type"], p["original"]) in getattr(
                self, "_pending_entries", set()) else "未替换"
            self.pending_list.addItem(
                f"[{flag}] [{lab}] {p['original']}"
                f"  (置信度 {p.get('conf', 0):.2f}, {src})")

    def _review_pending_selected(self) -> list:
        rows = sorted({i.row() for i in self.pending_list.selectedIndexes()})
        pend = [p for p in getattr(self, "review_pending", [])
                if p.get("status") == "pending"]
        return [pend[r] for r in rows if 0 <= r < len(pend)]

    def _review_pending_accept(self) -> None:
        from . import review as review_mod

        sel = self._review_pending_selected()
        if not sel:
            QMessageBox.information(self, "提示", "请先选中待确认条目。")
            return
        entries = getattr(self, "_pending_entries", set())
        held = [p for p in sel if (p["type"], p["original"]) not in entries]
        flagged = [p for p in sel if (p["type"], p["original"]) in entries]
        for p in held:
            # hold 形态：未替换——转 r104 补录管道，重跑时按类型生成假名替换
            self.review_manuals.append(
                review_mod.ManualEntry(type=p["type"], original=p["original"],
                                       pseudonym=""))
            p["status"] = "accepted"
        for p in flagged:
            # flag 形态：已替换——采纳即保持现假名，无动作
            p["status"] = "accepted"
        self._review_pending_render()
        self._review_manual_render()
        if held:
            self._review_log(
                f"已采纳 {len(held)} 条未替换待确认（转补录管道）；"
                "点「应用复核并重跑」生效。")
        if flagged:
            self._review_log(
                f"{len(flagged)} 条已替换（flag）待确认保持现假名；"
                "如需还原请在上方表格该行选「授权回填」。")

    def _review_pending_dismiss(self) -> None:
        sel = self._review_pending_selected()
        if not sel:
            QMessageBox.information(self, "提示", "请先选中待确认条目。")
            return
        entries = getattr(self, "_pending_entries", set())
        held = [p for p in sel if (p["type"], p["original"]) not in entries]
        for p in sel:
            p["status"] = "dismissed"
        self._review_pending_render()
        self._review_log(
            f"已放弃 {len(sel)} 条待确认。"
            + ("未替换条目保持原文（hold）；" if held else "")
            + "已替换条目（flag）保持现假名，如需还原请用表格「授权回填」。")

    # ---------------- r104：人工补录 ----------------


    def _review_manual_add(self) -> None:
        from . import review as review_mod

        etype = self.cb_manual_type.currentData()
        text = self.ed_manual_text.text().strip()
        pseudo = self.ed_manual_pseudo.text().strip()
        entry = review_mod.ManualEntry(type=etype, original=text, pseudonym=pseudo)
        if not entry.is_valid():
            QMessageBox.information(self, "提示", "补录的实体类型与原文不能为空。")
            return
        if any(m.type == entry.type and m.normalized_original() == entry.normalized_original()
               for m in self.review_manuals):
            QMessageBox.information(self, "提示", "该补录条目已存在（类型与原文归一化后相同）。")
            return
        self.review_manuals.append(entry)
        self._review_manual_render()
        self.ed_manual_text.clear()
        self.ed_manual_pseudo.clear()
        self._review_log(
            f"已添加补录：{ENTITY_LABELS.get(entry.type, entry.type)} / "
            f"{entry.original}" + (f" / 自定义值：{entry.pseudonym}" if entry.pseudonym else " / 自动假名"))


    def _review_manual_del(self) -> None:
        row = self.manual_list.currentRow()
        if 0 <= row < len(self.review_manuals):
            self.review_manuals.pop(row)
            self._review_manual_render()


    def _review_manual_render(self) -> None:
        self.manual_list.clear()
        for m in self.review_manuals:
            label = f"{ENTITY_LABELS.get(m.type, m.type)} ｜ {m.original}" \
                    + (f" ｜ 自定义值：{m.pseudonym}" if m.pseudonym else " ｜ 自动假名")
            self.manual_list.addItem(label)

    # ---------------- 决策收集 ----------------


    def _review_decisions(self):
        from . import review as review_mod
        from .review import ReviewDecision

        out = []
        for p, (combo, custom) in zip(self.review_pairs, self.review_rows):
            decision = combo.currentData()
            custom_val = custom.text().strip()
            out.append(review_mod.ReviewPair(
                type=p.type, original=p.original, pseudonym=p.pseudonym,
                decision=decision,
                custom_pseudonym=custom_val if decision == ReviewDecision.CUSTOM else ""))
        return out


    def _review_export_record(self) -> None:
        from . import review as review_mod

        if not self.review_pairs:
            QMessageBox.information(self, "提示", "请先载入映射表。")
            return
        decisions = self._review_decisions()
        map_path = self.ed_review_map.text().strip()
        out_root = os.path.dirname(os.path.abspath(map_path)) if map_path else ""
        default_rec = os.path.join(out_root or ".", "复核记录.json")
        rec_path, _ = QFileDialog.getSaveFileName(
            self, "导出复核记录", default_rec, filter="JSON (*.json)")
        if not rec_path:
            return
        review_mod.export_review_record(
            decisions, rec_path, source_root=self.ed_review_source.text().strip(),
            output_root=out_root, manual_entries=list(self.review_manuals))
        QMessageBox.information(self, "完成", f"复核记录已导出：{rec_path}")


    def _review_export(self) -> None:
        from . import review as review_mod
        from .review import ReviewDecision

        map_path = self.ed_review_map.text().strip()
        source = self.ed_review_source.text().strip()
        if not map_path or not os.path.isfile(map_path):
            QMessageBox.information(self, "提示", "请先选择有效的映射表。")
            return
        if not source or not (os.path.isfile(source) or os.path.isdir(source)):
            QMessageBox.information(self, "提示", "请选择原始待脱敏源（文件夹或文件）。")
            return
        decisions = self._review_decisions()
        if any(d.decision == ReviewDecision.CUSTOM and not d.custom_pseudonym
               for d in decisions):
            QMessageBox.information(self, "提示", "「修改假名」的条目必须填写自定义值。")
            return
        manuals = list(self.review_manuals)
        # 复核重跑沿用「脱敏」页当前设置（策略/跳过开关等）；若与原脱敏设置不同，
        # 未改条目可能略有差异——此处强制生成映射表，保持与「可用复核台」口径一致。
        cfg = self._config_from_ui()
        cfg.write_mapping = True
        cfg.password = self.ed_review_pwd.text()
        if not cfg.password:
            QMessageBox.warning(self, "需要密码",
                "导出复核稿会生成映射表，必须填写复核密码，否则映射表将明文落盘。")
            return
        from .mapping import validate_password
        _pw_err = validate_password(cfg.password)
        if _pw_err:
            QMessageBox.warning(self, "密码太弱",
                "复核密码不合格：%s。规则：至少 8 位，且同时包含字母和数字。" % _pw_err)
            return
        out_root_override = os.path.dirname(os.path.abspath(map_path)) + "_复核"
        if self._worker is not None:
            return
        self.btn_review_export.setEnabled(False)
        self.btn_run.setEnabled(False)
        self.review_log.clear()
        self.review_progress.setValue(0)

        def fn(log, progress, cancel, page_progress=None):
            return review_mod.apply_review(
                map_path, source, decisions, cfg, log=log,
                out_root_override=out_root_override, manual_entries=manuals)

        # r356：parent=self 让 Qt 持有 QThread 的 C++ 对象，Python 引用置 None
        # 不再触发析构；finished 由 run() 返回后发出，那时 deleteLater 才安全。
        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self._review_log)
        w.progress.connect(self._review_on_progress)
        w.finishedWith.connect(self._review_on_done)
        w.failed.connect(self._review_on_failed)
        self._worker = w
        self._retired_workers.append(w)
        w.start()


    def _review_on_progress(self, done: int, total: int, name: str) -> None:
        if total > 0:
            self.review_progress.setValue(int(done * 100 / total))


    def _review_on_done(self, report) -> None:
        self._release_worker()
        self.review_progress.setValue(100)
        self.review_log.append("")
        self.review_log.append(report.render())
        out_dir = os.path.dirname(os.path.abspath(
            self.ed_review_map.text().strip())) + "_复核"
        try:
            QMessageBox.information(
                self, "复核稿完成",
                f"处理文件：{len(report.results)}（成功 {report.ok_count}）\n"
                f"替换实体：{report.replaced_total} 处\n"
                f"复核稿已写入：{out_dir}\n"
                f"（含改写后的映射表；敏感信息须本机保管、不得随脱敏稿外发）")
        finally:
            # r358：弹窗关闭后才恢复按钮——模态期间保持禁用，杜绝将来
            # 弹窗改非模态时被再次点击触发第二个任务。finally 保证异常也恢复。
            self.btn_review_export.setEnabled(True)
            self.btn_run.setEnabled(True)


    def _review_on_failed(self, tb: str) -> None:
        self._release_worker()
        self.review_log.append(tb)
        try:
            QMessageBox.critical(self, "出错", "导出复核稿异常，详见日志。")
        finally:
            self.btn_review_export.setEnabled(True)
            self.btn_run.setEnabled(True)

    # ------------------------------------------------------------ 关于页（r107）
