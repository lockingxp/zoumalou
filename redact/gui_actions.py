"""MainWindow Actions Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

文件选取/对话框/预览/运行控制。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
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
    _QSS_WARN,
    _asset_path,
    _dialog_button_row,
    _resolved_qss,
)


class MainWindowActionsMixin:

    def _add_paths(self, paths: List[str]) -> None:
        existing = {self.list_widget.item(i).text()
                    for i in range(self.list_widget.count())}
        for p in paths:
            ap = os.path.abspath(p)
            if ap not in existing:
                self.list_widget.addItem(ap)
                existing.add(ap)
        self._sync_page_progress_visible()
        self._log(f"已添加 {len(paths)} 个路径，共 {self.list_widget.count()} 项")


    def _pick_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "选择文件")
        if files:
            self._add_paths(files)
        self._sync_page_progress_visible()


    def _pick_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "选择文件夹")
        if d:
            self._add_paths([d])


    def _remove_selected(self) -> None:
        for item in self.list_widget.selectedItems():
            self.list_widget.takeItem(self.list_widget.row(item))
        # r359：移除最后一个 PDF 后立即同步进度条显隐，避免滞后跳变。
        self._sync_page_progress_visible()


    def _pick_restore(self) -> None:
        p = QFileDialog.getExistingDirectory(self, "选择待还原的文件夹")
        if p:
            self.ed_restore_inputs.setText(p)


    def _pick_map(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "选择映射表", filter="映射表 (*.map);;所有文件 (*.*)")
        if p:
            self.ed_restore_map.setText(p)


    def _open_selection_mark(self) -> None:
        """r353（Z-0045）：版式划词补标——PDF 渲染图上拖选取词进强制词库。"""
        default_dir = ""
        for i in range(self.list_widget.count()):
            it = self.list_widget.item(i)
            p = os.path.dirname(it.text()) if it else ""
            if p and os.path.isdir(p):
                default_dir = p
                break
        dlg = SelectionMarkDialog(self, default_dir=default_dir)
        dlg.exec_()


    def _open_blacklist(self) -> None:
        """r107：强制脱敏词库（黑名单）维护对话框（r481：对话框构造见 ui 子模块）。"""
        from . import wordlist
        from .ui.wordlist_dialogs import edit_wordlist, load_initial

        path = wordlist.default_path()
        hint = (
            "每行一个词，# 开头为注释，空行忽略。文件：\n%s\n"
            "按原样匹配（区分大小写与全/半角），允许字间 0~1 个空白/连字符；\n"
            "去分隔符后不足 2 字符的词自动忽略。识别器漏掉的命中会被强制\n"
            "遮罩，且优先于白名单豁免；与已识别区间重叠的出现按已替换处理。" % path)
        edit_wordlist(self, title="强制脱敏词库（黑名单）", hint=hint, path=path,
                      initial_text=load_initial(path, example=wordlist.example_text()),
                      log=lambda m: self._log(
                          m.replace("强制脱敏词库（黑名单）已保存", "强制脱敏词库已保存")))


    def _open_whitelist(self) -> None:
        """r109：豁免词库（白名单）维护对话框——与黑名单风格统一。"""
        from . import wordlist
        from .ui.wordlist_dialogs import edit_wordlist, load_initial

        path = wordlist.default_path(wordlist.WHITELIST_FILENAME)
        hint = (
            "每行一个词，# 开头为注释，空行忽略。文件：\n%s\n"
            "这些词整体不脱敏（如需要保留的机关全称）；空白按子串匹配。\n"
            "注意：强制脱敏词库的命中优先于白名单——必脱的词填黑名单。" % path)
        edit_wordlist(self, title="豁免词库（白名单）", hint=hint, path=path,
                      initial_text=load_initial(path, example=""),
                      log=lambda m: self._log(m.replace("豁免词库（白名单）已保存", "豁免词库已保存")))


    def _open_advanced(self) -> None:
        """r328 / Z-0043：高级选项对话框。

        承载 8 个原本只能改 config.json 的开关：6 个 bool（脱敏质量/安全）
        + 2 个复核双阈值。对话框不占主窗口布局，故 r138 零滚动条不受影响。
        状态存 self._advanced，未打开或未调整时保持 RedactConfig 默认值，
        默认链路产物逐字节不变。
        """
        dlg = QDialog(self)
        dlg.setWindowTitle("高级选项（脱敏质量与安全）")
        v = QVBoxLayout(dlg)
        hint = QLabel(
            "这些开关默认与本版本一致，未调整时脱敏结果逐字节不变。\n"
            "前三项直接关系漏脱与安全，建议按需开启；阈值调整只影响报告的"
            "复核分桶，不改变脱敏结果。")
        hint.setWordWrap(True)
        hint.setStyleSheet(_QSS_HINT)
        v.addWidget(hint)

        f = QFormLayout()
        cks: dict = {}
        specs = (
            ("overlap_trim", "跨类型重叠裁剪（修漏脱，r273）",
             "重叠候选裁剪后保留剩余子段，减少跨类型部分重叠的漏脱。开启会改变产物，须重跑验证。"),
            ("merge_same_type", "同类型并集合并（修漏脱，r293）",
             "同类型相交或相邻的候选先并集合并再仲裁，避免同类型重叠时留明文。开启会改变产物。"),
            ("strip_active_content", "剥离 SVG/HTML 脚本与外链（安全硬化，r176）",
             "剥离 on* 事件、javascript:/data:text/html 伪协议与外链资源，降低脱敏稿打开时触发脚本或泄露 URL 的风险。"),
            ("verify_output", "产物原文残留验证（默认开）",
             "写盘后重抽文本比对本批原文是否残留，只记数量不记原文。关掉只少一层防线，不改变脱敏结果。"),
            ("context_enhance", "上下文置信度增强（默认开，r58）",
             "按实体类型的标签词提升置信度。关闭会改变部分低置信度命中的分桶。"),
            ("pdf_rasterize_scan", "扫描页自动转图涂黑（默认开）",
             "扫描型 PDF 页自动光栅化后像素级涂黑；关闭则按 PDF 方式设置处理。"),
            ("pseudonym_randomize", "假名批次间随机化（默认开，r341）",
             "开启：同原文每批假名不同，防映射表反推（r334）。关闭：退回确定性假名，"
             "同原文任何批次都同假名，便于跨批对照/复现历史产物。关闭会改变产物，须重跑。"),
            ("write_report", "生成脱敏报告文件（默认开，r362）",
             "开启：每个输出根写一份脱敏报告.txt。关闭：只把报告显示在界面，不落盘。"),
            ("loose_detection", "宽松识别（默认开，r364）",
             "变形电话正则、证件语境下强制替换校验位不过的号、低文本度段落识别。"
             "取消勾选可退回原策略（疑似号仅上报不替换）；业务词保护/地址清洗/"
             "证件号一致性/二进制守卫为错误修复，始终生效不可关闭。"),
        )
        for key, label, tip in specs:
            ck = QCheckBox(label)
            ck.setChecked(bool(self._advanced[key]))
            ck.setToolTip(tip)
            cks[key] = ck
            f.addRow(ck)

        sp_low = QDoubleSpinBox()
        sp_low.setRange(0.0, 1.0)
        sp_low.setSingleStep(0.05)
        sp_low.setDecimals(2)
        sp_low.setValue(float(self._advanced["low_conf_threshold"]))
        sp_low.setToolTip("低于此值的命中进「建议人工复核」节。只影响报告分桶，不改脱敏结果。")
        f.addRow("复核线（低置信阈值）：", sp_low)
        sp_drop = QDoubleSpinBox()
        sp_drop.setRange(0.0, 1.0)
        sp_drop.setSingleStep(0.05)
        sp_drop.setDecimals(2)
        sp_drop.setValue(float(self._advanced["drop_line"]))
        sp_drop.setToolTip("低于此值的候选直接丢弃、连复核都不进。须低于复核线。")
        f.addRow("丢弃线：", sp_drop)
        # Z-0232：低置信灰区待确认流（默认 off 零行为变化）
        cb_pending = QComboBox()
        cb_pending.addItem("关闭（默认，零行为变化）", "off")
        cb_pending.addItem("标记（照常替换+登记待复核）", "flag")
        cb_pending.addItem("拦截（灰区不替换，待确认组人工兜底）", "hold")
        _cur = str(self._advanced.get("pending_triage", "off"))
        _idx = cb_pending.findData(_cur)
        cb_pending.setCurrentIndex(_idx if _idx >= 0 else 0)
        cb_pending.setToolTip(
            "低置信灰区（校准置信度 0.60~0.75）命中的处置方式。\n"
            "关闭=灰区照常替换（与历史版本一致）；标记=照常替换但在映射表"
            "登记待复核；拦截=灰区不替换，进复核页待确认组人工采纳/放弃。")
        f.addRow("灰区待确认流：", cb_pending)
        # r362：线程数与分片设置入口（用户长期诉求：自主选择几线程/多大分片）
        sp_workers = QSpinBox()
        sp_workers.setRange(0, 64)
        sp_workers.setValue(int(self._advanced["max_workers"]))
        sp_workers.setToolTip("文件级并发线程数；0 为自动按机器性能分档，调大提升多核吞吐。")
        f.addRow("并发线程数（0=自动）：", sp_workers)
        sp_bworkers = QSpinBox()
        sp_bworkers.setRange(0, 16)
        sp_bworkers.setValue(int(self._advanced["batch_workers"]))
        sp_bworkers.setToolTip(
            "分片模式并发子进程数；0=自动按机器分档（≤4 核 1 路，更多核按内存取 1/2/4），"
            "默认 1；调大提升大批量吞吐但增加模型内存占用。")
        f.addRow("分片并发进程数：", sp_bworkers)
        sp_shard_n = QSpinBox()
        sp_shard_n.setRange(1, 100000)
        sp_shard_n.setValue(int(getattr(self, "_shard_threshold", 100)))
        sp_shard_n.setToolTip("文件数达到此值即自动启用子进程分片，默认 100。")
        f.addRow("分片阈值（文件数）：", sp_shard_n)
        sp_shard_mb = QDoubleSpinBox()
        sp_shard_mb.setRange(1.0, 10240.0)
        sp_shard_mb.setDecimals(1)
        sp_shard_mb.setValue(float(getattr(self, "_shard_size_mb", 1024.0)))
        sp_shard_mb.setToolTip("输入总大小达到此值（MB）也自动分片，默认 1024（1GB）。")
        f.addRow("分片阈值（MB）：", sp_shard_mb)
        v.addLayout(f)

        # r543：自定义正则管理入口（高级功能归高级选项，零主布局改动）
        row_cp = QHBoxLayout()
        b_cp = QPushButton("自定义正则（补漏）…")
        b_cp.setToolTip(
            "维护用户自定义正则规则：识别器与全部补召层都覆盖不到的形态\n"
            "（领域特有编号/代号/行文惯例）由自写正则兜底补召。\n"
            "命中按「强制脱敏词」假名替换、可还原；与主路命中重叠自动让位。\n"
            "入库前做正则编译校验+样例计时预检（防灾难性回溯）。")
        b_cp.clicked.connect(self._open_custom_patterns)
        row_cp.addWidget(b_cp)
        row_cp.addStretch(1)
        v.addLayout(row_cp)

        bb, save, cancel = _dialog_button_row()
        v.addLayout(bb)
        save.clicked.connect(dlg.accept)
        cancel.clicked.connect(dlg.reject)
        if dlg.exec_() == QDialog.Accepted:
            low, drop = float(sp_low.value()), float(sp_drop.value())
            # 双阈值约束：丢弃线必须低于复核线（config.py 语义），非法则回退默认值
            if drop >= low:
                QMessageBox.warning(
                    self, "阈值不合法",
                    f"丢弃线（{drop:.2f}）必须低于复核线（{low:.2f}），本次未保存，请重设。")
                return
            for key, ck in cks.items():
                self._advanced[key] = ck.isChecked()
            self._advanced["low_conf_threshold"] = low
            self._advanced["drop_line"] = drop
            self._advanced["pending_triage"] = str(cb_pending.currentData())
            # r362：线程/分片数值写入（分片阈值单独存，供 use_shard 判定用）
            self._advanced["max_workers"] = int(sp_workers.value())
            self._advanced["batch_workers"] = int(sp_bworkers.value())
            self._shard_threshold = int(sp_shard_n.value())
            self._shard_size_mb = float(sp_shard_mb.value())
            self._log("高级选项已更新（保存后对本次及后续脱敏生效）")


    def _open_custom_patterns(self) -> None:
        """r543：用户自定义正则管理对话框（J-0248，补漏模式）。

        列表管理（勾选=启用）+ 添加/编辑/删除；编辑区带 compile 校验与
        样例计时预检（样例匹配超过 0.5s 警告灾难性回溯风险）。规则存
        self._custom_patterns（会话级），_collect_config 时直传引擎。
        语义与强制脱敏词库同构：只补不抢、CUSTOM 假名可还原。
        """
        import re
        dlg = QDialog(self)
        dlg.setWindowTitle("自定义正则（补漏模式）")
        v = QVBoxLayout(dlg)
        hint = QLabel(
            "识别器与全部补召层都覆盖不到的形态，由自写正则兜底补召。\n"
            "命中按「强制脱敏词」类型假名替换（可还原）；与主路命中重叠\n"
            "自动让位（只补不抢）。规则仅本会话生效，默认空=零变化。")
        hint.setWordWrap(True)
        hint.setStyleSheet(_QSS_HINT)
        v.addWidget(hint)

        lw = QListWidget(dlg)
        lw.setMinimumHeight(160)
        for item in self._custom_patterns:
            it = QListWidgetItem(("[%s] %s" %
                                  ("√" if item.get("enabled", True) else " ",
                                   item.get("name", ""))))
            it.setData(Qt.UserRole, dict(item))
            lw.addItem(it)
        v.addWidget(lw)

        row_btn = QHBoxLayout()
        b_add = QPushButton("添加…")
        b_edit = QPushButton("编辑…")
        b_del = QPushButton("删除")
        row_btn.addWidget(b_add)
        row_btn.addWidget(b_edit)
        row_btn.addWidget(b_del)
        v.addLayout(row_btn)

        def _reload():
            lw.clear()
            for item in self._custom_patterns:
                it = QListWidgetItem(("[%s] %s" %
                                      ("√" if item.get("enabled", True)
                                       else " ", item.get("name", ""))))
                it.setData(Qt.UserRole, dict(item))
                lw.addItem(it)

        def _current_index():
            r = lw.currentRow()
            return r if r >= 0 else None

        def _edit_dialog(item=None):
            ed = QDialog(dlg)
            ed.setWindowTitle("编辑规则" if item else "添加规则")
            fv = QVBoxLayout(ed)
            form = QFormLayout()
            ed_name = QLineEdit()
            ed_name.setText(item.get("name", "") if item else "")
            ed_pat = QLineEdit()
            ed_pat.setText(item.get("pattern", "") if item else "")
            ed_pat.setToolTip(
                "Python 正则（在折叠文本上匹配）。只写「要找什么」，\n"
                "替换由引擎按强制脱敏词假名生成。")
            form.addRow("规则名：", ed_name)
            form.addRow("正则：", ed_pat)
            fv.addLayout(form)
            ed_sample = QPlainTextEdit()
            ed_sample.setPlaceholderText(
                "（可选）粘贴一段样例文本，点「测试」看命中数与耗时")
            ed_sample.setMaximumHeight(80)
            fv.addWidget(QLabel("样例文本（测试预检）："))
            fv.addWidget(ed_sample)
            ed_out = QLabel("")
            ed_out.setWordWrap(True)
            fv.addWidget(ed_out)
            row_t = QHBoxLayout()
            b_test = QPushButton("测试")
            row_t.addWidget(b_test)
            row_t.addStretch(1)
            fv.addLayout(row_t)

            def _do_test():
                pat = ed_pat.text()
                try:
                    rx = re.compile(pat)
                except re.error as exc:
                    ed_out.setText("正则非法：%s" % exc)
                    return
                # r613（J-0241）：嵌套量词是灾难性回溯的必要结构，
                # config 入库时会整条丢弃——录入时即提示，避免用户
                # 保存后才发现规则静默消失。
                from .regex_guard import has_nested_repeat
                if has_nested_repeat(pat):
                    ed_out.setText(
                        "⚠ 正则含嵌套量词（如 (a+)+），可能灾难性回溯；"
                        "该规则禁止入库，请改写为无嵌套形式。")
                    return
                sample = ed_sample.toPlainText()
                if not sample:
                    ed_out.setText("正则合法。填入样例文本可测命中与耗时。")
                    return
                # r544 审计：回溯爆炸的正则会在 findall 上挂死 GUI 线程——
                # 测试放子线程 + 2 秒超时。shutdown(wait=False) 立即返回
                # 不等挂死线程（泄漏一个忙线程优于界面冻结；进程退出时
                # 解释器会兜底回收）。
                import time as _t
                from concurrent.futures import ThreadPoolExecutor

                def _run():
                    t0 = _t.perf_counter()
                    hits = len(rx.findall(sample))
                    return hits, _t.perf_counter() - t0

                _pool = ThreadPoolExecutor(max_workers=1)
                fut = _pool.submit(_run)
                try:
                    hits, el = fut.result(timeout=2.0)
                except TimeoutError:
                    _pool.shutdown(wait=False)
                    ed_out.setText(
                        "⚠ 样例匹配超过 2 秒未完成——灾难性回溯，"
                        "该正则禁止入库，请简化（缩小嵌套/量化器范围）。")
                    return
                _pool.shutdown(wait=False)
                msg = "命中 %d 处，耗时 %.3f 秒" % (hits, el)
                if el > 0.5:
                    msg += "（⚠ 超过 0.5 秒，疑灾难性回溯，请简化正则）"
                ed_out.setText(msg)

            b_test.clicked.connect(_do_test)
            bb2, ok2, cancel2 = _dialog_button_row()
            fv.addLayout(bb2)
            ok2.clicked.connect(ed.accept)
            cancel2.clicked.connect(ed.reject)
            if ed.exec_() != QDialog.Accepted:
                return None
            name = ed_name.text().strip()
            pat = ed_pat.text()
            if not name or not pat:
                QMessageBox.warning(ed, "不完整",
                                    "规则名与正则均不能为空。")
                return None
            try:
                re.compile(pat)
            except re.error as exc:
                QMessageBox.warning(ed, "正则非法",
                                    "正则编译失败：%s" % exc)
                return None
            # r544 审计：编辑时保留原 enabled（双击禁用后编辑保存不得重置）
            return {"name": name, "pattern": pat,
                    "enabled": bool(item.get("enabled", True)) if item else True}

        def _on_add():
            item = _edit_dialog(None)
            if item is not None:
                self._custom_patterns.append(item)
                _reload()

        def _on_edit():
            r = _current_index()
            if r is None:
                return
            item = _edit_dialog(dict(self._custom_patterns[r]))
            if item is not None:
                self._custom_patterns[r] = item
                _reload()

        def _on_del():
            r = _current_index()
            if r is None:
                return
            # 勾选切换与删除分离：双击列表项切换启用状态
            del self._custom_patterns[r]
            _reload()

        def _on_dbl(r):
            if 0 <= r < len(self._custom_patterns):
                self._custom_patterns[r]["enabled"] = not \
                    self._custom_patterns[r].get("enabled", True)
                _reload()

        b_add.clicked.connect(_on_add)
        b_edit.clicked.connect(_on_edit)
        b_del.clicked.connect(_on_del)
        lw.itemDoubleClicked.connect(
            lambda it: _on_dbl(lw.row(it)))
        bb, save, cancel = _dialog_button_row()
        v.addLayout(bb)
        save.clicked.connect(dlg.accept)
        cancel.clicked.connect(dlg.reject)
        if dlg.exec_() == QDialog.Accepted:
            self._log("自定义正则已更新（%d 条，保存后对本次脱敏生效）"
                      % len(self._custom_patterns))


    def _open_pseudonym_style(self) -> None:
        """P0 可读性（2026-11-27 用户令）：假名样式对话框。

        设置脱敏产物中假名的视觉样式（加粗/颜色/下划线/斜体），让脱敏
        部分一眼可辨、便于人工核对。状态存 self._pseudonym_style，三页
        （脱敏/还原/复核）按钮共享；默认全关时产物逐字节不变。
        当前作用于 docx（run 级 rPr 注入）；txt 无样式概念。
        """
        dlg = QDialog(self)
        dlg.setWindowTitle("假名样式（脱敏产物可读性）")
        v = QVBoxLayout(dlg)
        hint = QLabel(
            "给脱敏产物中的假名套用视觉样式，让「哪些内容被脱敏过」一眼可辨。\n"
            "当前作用于 docx 产物（run 级）；txt 等纯文本无样式概念。\n"
            "默认红色加粗；全部不勾选时产物与历史版本逐字节一致。\n"
            "同一设置在脱敏/还原/复核三页共用。")
        hint.setWordWrap(True)
        hint.setStyleSheet(_QSS_HINT)
        v.addWidget(hint)

        f = QFormLayout()
        ck_bold = QCheckBox("加粗")
        ck_bold.setChecked(bool(self._pseudonym_style.get("bold")))
        ck_bold.setToolTip("假名以粗体显示（w:b）。")
        ck_underline = QCheckBox("下划线")
        ck_underline.setChecked(bool(self._pseudonym_style.get("underline")))
        ck_underline.setToolTip("假名加下划线（w:u single）。")
        ck_italic = QCheckBox("斜体")
        ck_italic.setChecked(bool(self._pseudonym_style.get("italic")))
        ck_italic.setToolTip("假名以斜体显示（w:i）。")
        cb_color = QComboBox()
        _COLORS = (
            ("默认（不着色）", ""),
            ("红", "#FF0000"),
            ("蓝", "#0000FF"),
            ("绿", "#008000"),
            ("紫", "#800080"),
            ("橙", "#FFA500"),
        )
        for _label, _hex in _COLORS:
            cb_color.addItem(_label, _hex)
        _cur = str(self._pseudonym_style.get("color") or "")
        _idx = max(0, cb_color.findData(_cur))
        cb_color.setCurrentIndex(_idx)
        cb_color.setToolTip("假名文字颜色（w:color）。默认不着色。")
        f.addRow("加粗：", ck_bold)
        f.addRow("下划线：", ck_underline)
        f.addRow("斜体：", ck_italic)
        f.addRow("颜色：", cb_color)
        v.addLayout(f)

        note = QLabel(
            "提示：样式只改变观感，不影响脱敏与还原逻辑；"
            "映射表与报告不受影响。")
        note.setWordWrap(True)
        note.setStyleSheet(_QSS_HINT)
        v.addWidget(note)

        bb, save, cancel = _dialog_button_row()
        v.addLayout(bb)
        save.clicked.connect(dlg.accept)
        cancel.clicked.connect(dlg.reject)
        if dlg.exec_() == QDialog.Accepted:
            style = {}
            if ck_bold.isChecked():
                style["bold"] = True
            if ck_underline.isChecked():
                style["underline"] = True
            if ck_italic.isChecked():
                style["italic"] = True
            color = str(cb_color.currentData() or "")
            if color:
                style["color"] = color
            self._pseudonym_style = style
            self._refresh_style_buttons()   # r534：按钮摘要同步
            if style:
                self._log("假名样式已更新：" + "、".join(
                    (["加粗"] if style.get("bold") else [])
                    + (["下划线"] if style.get("underline") else [])
                    + (["斜体"] if style.get("italic") else [])
                    + ([f"颜色 {style['color']}"] if style.get("color") else []))
                    + "（对本次及后续脱敏的 docx 产物生效）")
            else:
                self._log("假名样式已全部关闭（产物与历史版本一致）")


    # ------------------------------------------------------------ 联网管控
    def _open_firewall_dialog(self) -> None:
        """r534（2026-11-29 用户令）：联网管控对话框。

        用 Windows 防火墙出站规则阻止本程序联网——完全离线铁律的
        系统级兜底，比代码自律更强：用户可在防火墙控制面板核验，
        也可随时在本对话框一键恢复。
        需要管理员权限：无权限时经 UAC 提权执行 netsh。
        """
        from . import firewall as fw

        dlg = QDialog(self)
        dlg.setWindowTitle("联网管控（Windows 防火墙）")
        v = QVBoxLayout(dlg)
        blocked = fw.rule_exists()
        status = QLabel(
            "当前状态：已禁止联网（防火墙出站规则生效中）" if blocked
            else "当前状态：未阻止（规则不存在）")
        status.setStyleSheet(_QSS_OK if blocked else _QSS_WARN)
        v.addWidget(status)

        hint = QLabel(
            "本程序完全离线运行，此按钮是系统级兜底：向 Windows 防火墙"
            "添加一条出站阻止规则，禁止本程序（%s）发起任何网络连接。\n"
            "· 需要 Windows 管理员权限，点击后会弹出 UAC 确认框；\n"
            "· 规则名「%s」，可随时在 Windows 防火墙控制面板核验；\n"
            "· 恢复联网：点下方「恢复本项目联网」删除规则即可。\n"
            "注意：本程序脱敏功能不依赖网络，禁止联网不影响任何功能。"
            % (fw.exe_path() or "（未检测到 exe）", fw.RULE_NAME))
        hint.setWordWrap(True)
        hint.setStyleSheet(_QSS_HINT)
        v.addWidget(hint)

        btn_block = QPushButton("禁止本项目联网")
        btn_block.setEnabled(not blocked)
        btn_unblock = QPushButton("恢复本项目联网")
        btn_unblock.setEnabled(blocked)
        row = QHBoxLayout()
        row.addWidget(btn_block)
        row.addWidget(btn_unblock)
        v.addLayout(row)

        result = QLabel("")
        result.setWordWrap(True)
        v.addWidget(result)

        def _apply(fn) -> None:
            ok, msg = fn()
            result.setText(msg)
            result.setStyleSheet(_QSS_OK if ok else _QSS_WARN)
            self._log(("联网管控：" if ok else "联网管控失败：") + msg)
            # 刷新状态与按钮可用性
            now_blocked = fw.rule_exists()
            status.setText(
                "当前状态：已禁止联网（防火墙出站规则生效中）" if now_blocked
                else "当前状态：未阻止（规则不存在）")
            status.setStyleSheet(_QSS_OK if now_blocked else _QSS_WARN)
            btn_block.setEnabled(not now_blocked)
            btn_unblock.setEnabled(now_blocked)

        btn_block.clicked.connect(lambda: _apply(fw.block))
        btn_unblock.clicked.connect(lambda: _apply(fw.unblock))

        def _apply_with_notice(fn) -> None:
            # r537 审计：fw.block/unblock 同步轮询规则生效（最长 30s），
            # 期间 GUI 主线程阻塞——先说明预期，避免「未响应」误判卡死。
            QMessageBox(
                QMessageBox.Information, "需要管理员权限",
                "点击「确定」后将弹出 UAC 授权框；\n"
                "授权后本窗口可能短暂无响应（最多 30 秒），\n"
                "规则生效后会自动刷新状态。",
                QMessageBox.Ok, self).exec_()
            _apply(fn)

        btn_block.clicked.connect(lambda: _apply_with_notice(fw.block))
        btn_unblock.clicked.connect(lambda: _apply_with_notice(fw.unblock))

        bb, close, _cancel = _dialog_button_row(save_text="关闭")
        v.addLayout(bb)
        close.clicked.connect(dlg.accept)
        dlg.exec_()

    # ------------------------------------------------------------ 剪贴板脱敏
    # r158+：纯文本「剪贴板 → 脱敏 → 弹窗展示 + 自动回写剪贴板」闭环。
    # 与文件脱敏的区别（必须明确告知用户）：零落盘、不生成映射表 → 不可还原；
    # 纯文本路径天然保版式（仅替换命中实体，换行/缩进/空格原样保留）。


    def _redact_clipboard_text(self, raw: str, engine=None, mapping=None) -> "tuple[str, int]":
        """内存内纯文本脱敏（零落盘、保版式），与 txt_handler.redact_text 同构。
        复用 GUI 当前配置（_config_from_ui），保证与文件脱敏口径一致。
        返回 (脱敏后文本, 替换处数)。engine/mapping 可外部传入以复用资源。
        """
        from .formats.txt_handler import redact_text_in_memory
        from .mapping import MappingStore
        from . import ner as _ner
        from .engine import RedactionEngine

        if engine is None or mapping is None:
            cfg = self._config_from_ui()
            # 强制脱敏词库（与文件脱敏一致）
            try:
                from . import wordlist
                cfg.blacklist = wordlist.load(wordlist.default_path())
            except OSError:
                cfg.blacklist = []
            mapping = MappingStore(cfg.password, cfg.session_salt)
            ner_inst = _ner.get_ner(cfg.use_ner, logger=self._log)
            engine = RedactionEngine(cfg, ner=ner_inst, logger=self._log, formula_seed="")
        return redact_text_in_memory(raw, engine, mapping)


    def _open_clipboard_dialog(self) -> None:
        """剪贴板脱敏对话框：读取剪贴板（HTML/RTF/纯文本）→ 脱敏 → 展示 + 自动回写。

        保版式：剪贴板若携带 HTML/RTF 富格式（Word/PDF 复制常带），则只脱敏文本节点 /
        文本跑并原样写回富格式，表格、加粗等版式保留；仅含纯文本时走纯文本通道。
        不可还原：零落盘、不生成映射表。
        """
        from .formats.rich_text import redact_rich_html, redact_rich_rtf, _tokenize_rtf
        from . import ner as _ner
        from .mapping import MappingStore
        from .engine import RedactionEngine

        dlg = QDialog(self)
        dlg.setWindowTitle("剪贴板脱敏（富格式保版式 · 不落盘 · 不可还原）")
        dlg.resize(680, 560)
        v = QVBoxLayout(dlg)

        hint = QLabel(
            "读取剪贴板后点「脱敏」：结果展示于下方并自动写回剪贴板。\n"
            "· 保版式：若剪贴板含 Word/PDF 复制来的 HTML/RTF 富格式（表格、加粗等），"
            "将只脱敏文字、原样保留版式回写；仅含纯文本时按纯文本处理。\n"
            "· 不落盘、不生成映射表 —— 脱敏稿不可还原，请确认无误再粘贴敏感内容。\n"
            "· 限制：无硬性字数上限（受内存限制）；启用「中文 NER」时超长文本会变慢，单次建议 ≤ 200 KB。\n"
            "· 富格式来源以剪贴板原始内容为准；如需手改文字，请先清空后粘贴为纯文本。")
        hint.setWordWrap(True)
        hint.setStyleSheet(_QSS_HINT)
        v.addWidget(hint)

        src_lbl = QLabel("来源：纯文本")
        v.addWidget(src_lbl)
        v.addWidget(QLabel("输入（可从剪贴板粘贴，或点「读取剪贴板」；富格式来源只读展示）"))
        te_in = QPlainTextEdit()
        te_in.setMinimumHeight(150)
        te_in.setPlainText(QApplication.clipboard().text() or "")
        v.addWidget(te_in, 1)

        hb = QHBoxLayout()
        b_read = QPushButton("读取剪贴板")
        b_redact = QPushButton("脱敏")
        hb.addStretch(1)
        hb.addWidget(b_read)
        hb.addWidget(b_redact)
        v.addLayout(hb)

        v.addWidget(QLabel("脱敏结果（已自动复制到剪贴板；不可还原，请自行留存）"))
        te_out = QPlainTextEdit()
        te_out.setMinimumHeight(150)
        te_out.setReadOnly(True)
        v.addWidget(te_out, 1)

        status = QLabel("")
        status.setStyleSheet(_QSS_OK)
        v.addWidget(status)

        # 当前剪贴板富格式来源（读取时设置；None 表示走纯文本）
        clip_state = {"html": None, "rtf": None}
        # r436（r408 红线 P1）：引擎构建（含 NER 模型加载，auto 档 487MB）
        # 原在对话框打开时主线程同步跑——打开即冻结数秒。改为只在主线程
        # 取控件快照（_config_from_ui 只读控件状态，开销小），重资源在
        # 「脱敏」点击后的 Worker 线程里惰性构建并缓存复用。
        cfg = self._config_from_ui()
        eng_state = {"engine": None, "mapping": None}

        def ensure_engine():
            """Worker 线程内构建/复用引擎与映射表（禁止在主线程调用）。"""
            if eng_state["engine"] is None or eng_state["mapping"] is None:
                try:
                    from . import wordlist
                    cfg.blacklist = wordlist.load(wordlist.default_path())
                except OSError:
                    cfg.blacklist = []
                mp = MappingStore(cfg.password, cfg.session_salt)
                ni = _ner.get_ner(cfg.use_ner, logger=self._log)
                eng_state["engine"] = RedactionEngine(
                    cfg, ner=ni, logger=self._log, formula_seed="")
                eng_state["mapping"] = mp
            return eng_state["engine"], eng_state["mapping"]

        def read_clipboard() -> None:
            clip_state["html"] = None
            clip_state["rtf"] = None
            md = QApplication.clipboard().mimeData()
            if md is None:
                te_in.setPlainText(QApplication.clipboard().text() or "")
                src_lbl.setText("来源：纯文本")
                return
            if md.hasHtml():
                clip_state["html"] = md.html()
                te_in.setPlainText(self._html_to_text(clip_state["html"]))
                src_lbl.setText("来源：HTML 富文本（脱敏后按原版式回写）")
            elif md.hasFormat("application/rtf") or md.hasFormat("text/rtf"):
                raw_rtf = bytes(md.data("application/rtf") or md.data("text/rtf") or b"")
                clip_state["rtf"] = raw_rtf
                segs, _ = _tokenize_rtf(raw_rtf.decode("utf-8", "ignore"))
                te_in.setPlainText("".join(c for t, c in segs if t))
                src_lbl.setText("来源：RTF 富文本（脱敏后按原版式回写）")
            else:
                te_in.setPlainText(md.text() or "")
                src_lbl.setText("来源：纯文本")

        def do_redact() -> None:
            # r409：引擎脱敏（长文本 NER+规则全量扫描）是重计算，主线程跑
            # 会冻结对话框——迁 Worker；剪贴板写回与 UI 更新留在主线程回调。
            if getattr(dlg, "_working", False):
                return
            html_snap = clip_state["html"]
            rtf_snap = clip_state["rtf"]
            raw = te_in.toPlainText()
            if html_snap is None and rtf_snap is None and not raw.strip():
                status.setText("输入为空，无需脱敏。")
                status.setStyleSheet(_QSS_WARN)
                return
            dlg._working = True
            b_redact.setEnabled(False)
            status.setText("脱敏中…")
            status.setStyleSheet(_QSS_HINT)

            def fn(log, progress, cancel, page_progress=None):
                # r436：引擎（含 NER 模型）在此处首次使用时构建——模型加载
                # 也落在 Worker 线程，对话框打开与点击都不冻结。
                engine, mapping = ensure_engine()
                if html_snap is not None:
                    out_html, out_plain, count = redact_rich_html(
                        html_snap, engine, mapping)
                    return ("HTML", out_html, out_plain, count)
                if rtf_snap is not None:
                    out_rtf, out_plain, count = redact_rich_rtf(
                        rtf_snap.decode("utf-8", "ignore"), engine, mapping)
                    return ("RTF", out_rtf, out_plain, count)
                result, count = self._redact_clipboard_text(raw, engine, mapping)
                return ("纯文本", None, result, count)

            w = Worker(fn, self)
            w.finished.connect(self._on_worker_finished)
            self._retired_workers.append(w)
            w.finishedWith.connect(_on_done)
            w.failed.connect(_on_failed)
            w.start()

        def _on_done(result) -> None:
            kind, rich, out_plain, count = result
            try:
                if kind == "HTML":
                    md = QMimeData()
                    md.setHtml(rich)
                    md.setText(out_plain)
                    QApplication.clipboard().setMimeData(md)
                elif kind == "RTF":
                    md = QMimeData()
                    md.setData("application/rtf", rich.encode("utf-8", "ignore"))
                    md.setText(out_plain)
                    QApplication.clipboard().setMimeData(md)
                else:
                    QApplication.clipboard().setText(out_plain)
                te_out.setPlainText(out_plain)
                size_kb = len(out_plain.encode("utf-8", "ignore")) / 1024.0
                status.setText(
                    f"已脱敏并复制到剪贴板（{kind}）：替换 {count} 处，"
                    f"结果约 {size_kb:.1f} KB。"
                    f"注意：本次未生成映射表，脱敏稿不可还原。")
                status.setStyleSheet(_QSS_OK)
            except RuntimeError:
                return  # 对话框已被用户关闭：仅丢弃结果，剪贴板不回写
            finally:
                dlg._working = False
                b_redact.setEnabled(True)

        def _on_failed(tb: str) -> None:
            try:
                last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
                status.setText(f"脱敏失败：{last}")
                status.setStyleSheet("color:#ff7b7b;font-size:11px;")
                self._log(f"剪贴板脱敏失败：{last!r}")
            except RuntimeError:
                return
            finally:
                dlg._working = False
                b_redact.setEnabled(True)

        b_read.clicked.connect(read_clipboard)
        b_redact.clicked.connect(do_redact)
        dlg.exec_()


    @staticmethod
    def _html_to_text(html_src: str) -> str:
        """粗略提取 HTML 可见文本（仅用于输入框展示，非脱敏依据）。"""
        import re
        import html as _h
        txt = re.sub(r"<!--.*?-->", "", html_src, flags=re.S)
        txt = re.sub(r"<[^>]+>", "", txt)
        return _h.unescape(txt).strip()


    def _preview(self) -> None:
        """r149：动态脱敏预览——选中单个文件时内存脱敏预览（不落盘）。"""
        from PySide6.QtWidgets import QDialog, QVBoxLayout, QPushButton, QHBoxLayout, QLabel

        items = [self.list_widget.item(i).text()
                 for i in range(self.list_widget.count())]
        if len(items) != 1:
            QMessageBox.information(self, "提示",
                "预览仅支持单个文件，请先只选一个文件。")
            return
        src = items[0]
        import os
        if not os.path.isfile(src):
            QMessageBox.information(self, "提示",
                "预览仅支持文件，不支持文件夹。")
            return

        cfg = self._config_from_ui()
        try:
            from . import wordlist
            cfg.blacklist = wordlist.load(wordlist.default_path())
        except OSError:
            cfg.blacklist = []

        dlg = QDialog(self)
        dlg.setWindowTitle("脱敏预览")
        dlg.setMinimumWidth(600)
        dlg.setMinimumHeight(400)
        lay = QVBoxLayout(dlg)

        info = QLabel(f"文件：{os.path.basename(src)}")
        lay.addWidget(info)

        te = QTextEdit()
        te.setReadOnly(True)
        lay.addWidget(te, 1)

        status = QLabel("正在脱敏预览…")
        status.setStyleSheet(_QSS_HINT)
        lay.addWidget(status)

        hb = QHBoxLayout()
        btn_close = QPushButton("关闭")
        btn_export = QPushButton("导出脱敏文件")
        btn_close.clicked.connect(dlg.accept)
        btn_export.clicked.connect(lambda: (dlg.done(1), self._export_preview(src, cfg)))
        hb.addWidget(btn_close)
        hb.addWidget(btn_export)
        lay.addLayout(hb)

        def fn(log, progress, cancel, page_progress=None):
            from .formats.txt_handler import redact_text_in_memory
            from .mapping import MappingStore
            from .engine import RedactionEngine
            from . import ner as _ner

            ner_inst = _ner.get_ner(cfg.use_ner, logger=log)
            engine = RedactionEngine(cfg, ner=ner_inst,
                                     logger=log, formula_seed="")
            mapping = MappingStore(cfg.password, cfg.session_salt)

            # 读取文件文本（复用 txt_handler 编码探测）
            from .formats.txt_handler import _read
            raw = _read(src)
            if not raw.strip():
                return "", 0
            return redact_text_in_memory(raw, engine, mapping)

        w = Worker(fn, self)
        w.finished.connect(lambda r: te.setPlainText(r[0]) or
                           status.setText(f"脱敏完成：{r[1]} 处替换"))
        w.failed.connect(lambda e: status.setText(f"预览失败：{e}") or
                         status.setStyleSheet(_QSS_WARN))
        self._retired_workers.append(w)
        w.start()
        dlg.exec()


    def _export_preview(self, src: str, cfg) -> None:
        """r149：预览后导出——调用主脱敏流程处理该文件。"""
        import os
        from .pipeline import run as pipeline_run

        dst = os.path.splitext(src)[0] + "_脱敏" + os.path.splitext(src)[1]
        self._log(f"预览导出：{os.path.basename(src)} → {os.path.basename(dst)}")
        pipeline_run([src], cfg, log=self._log, progress=None)


    def _run(self) -> None:
        if self._worker is not None:
            return
        inputs = [self.list_widget.item(i).text() for i in range(self.list_widget.count())]
        if not inputs:
            QMessageBox.information(self, "提示", "请先拖入或选择要脱敏的文件/文件夹")
            return
        cfg = self._config_from_ui()
        # r335：映射表落盘必须设密码（空则拒绝）——前端先拦，给明确提示，
        # 后端 pipeline.run 还有同一条校验兜底（CLI/webgui/分片同口径）。
        if cfg.write_mapping and not cfg.password:
            QMessageBox.warning(self, "需要密码",
                "已勾选「生成映射表」，但未填写映射表密码。\n"
                "映射表含原文与假名的对应关系，无密码将明文落盘，存在反推风险。\n"
                "请填写密码，或取消勾选「生成映射表」。")
            return
        # r339：密码强度规则（≥8 位、字母+数字），前端先拦给即时提示。
        if cfg.write_mapping:
            from .mapping import validate_password
            _pw_err = validate_password(cfg.password)
            if _pw_err:
                QMessageBox.warning(self, "密码太弱",
                    "映射表密码不合格：%s。\n"
                    "规则：至少 8 位，且同时包含字母和数字（不区分大小写）。" % _pw_err)
                return
        # r107：从词库文件加载强制脱敏词（对话框维护的持久文件；默认无文件=空）。
        try:
            from . import wordlist

            cfg.blacklist = wordlist.load(wordlist.default_path())
        except OSError as exc:
            self._log(f"强制脱敏词库读取失败，已按空词库继续：{exc}")
        self.btn_run.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self._pause_flag = threading.Event()
        self.btn_pause.setText("暂停")
        self.log.clear()
        self.progress.setValue(0)
        self.page_progress.setValue(0)
        self.page_progress.setFormat("PDF 逐页进度（处理 PDF 时激活）")

        # r178：大批量走短生命周期子进程分片（直击 r171 根因）；小批量仍进程内
        # pipeline.run（字节级产物逐字节不变）。GUI 是 windowed exe，分片子进程
        # 必须改用同目录 console 兄弟 exe（走马楼_CLI.exe），否则 stdout→devnull
        # 会让看门狗/进度心跳失效。
        # r409：分片决策（阈值判定 / 兄弟 exe 探测 / 批次临时目录）下沉
        # batch_runner.plan_shard，View 只消费 ShardPlan。
        from .batch_runner import (
            plan_shard, run_sharded, ShardedReport, cleanup_batch_dir,
        )

        plan = plan_shard(inputs, cfg)
        use_shard = plan.use_shard
        override_exe = plan.override_exe
        cfg_json_dir = plan.cfg_json_dir

        # r352：暂停按钮仅分片模式（大批量）可用——含 exe 缺失降级后的最终判定；
        # 小批量进程内 pipeline.run 不支持挂起，保持禁用。
        self.btn_pause.setEnabled(bool(use_shard))

        def fn(log, progress, cancel, page_progress=None):
            if use_shard:
                try:
                    summary = run_sharded(
                        inputs, cfg, log=log, progress=progress, cancel=cancel,
                        recursive=getattr(cfg, "recursive", True),
                        workers=max(0, int(getattr(cfg, "batch_workers", 1) or 0)),
                        override_exe=override_exe,
                        cfg_json_dir=cfg_json_dir,
                        # r352：暂停/恢复——轮询本 Event，挂起运行中子进程。
                        pause_cb=lambda: (
                            self._pause_flag.is_set()
                            if self._pause_flag is not None else False),
                    )
                finally:
                    # r265：子进程已全部结束（正常完成、取消或异常均会到这里），
                    # 立即删除本批次临时目录，避免配置与路径信息残留。
                    cleanup_batch_dir(cfg_json_dir)
                # r436（r408 红线 P1）：报告装配下沉 batch_runner.from_summary，
                # View 只消费现成 ShardedReport。
                return ShardedReport.from_summary(
                    summary, cfg.write_mapping,
                    mapping_password=getattr(cfg, "password", ""),
                    cfg=cfg)
            return pipeline.run(inputs, cfg, log=log, progress=progress,
                               cancel=cancel, page_progress_callback=page_progress)

        # r356：parent=self + retired 保活 + finished→deleteLater，杜绝
        # 完成信号到达时线程尚未返回就被析构（Qt6Core 0xc0000409 实证）。
        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self._log)
        w.progress.connect(self._on_progress)
        w.pageProgress.connect(self._on_page_progress)
        w.finishedWith.connect(self._on_done)
        w.failed.connect(self._on_failed)
        self._worker = w
        self._retired_workers.append(w)
        self._run_start = time.time()
        w.start()


    def _refresh_embedded_warning(self) -> None:
        """r449：OCR 关闭或扫描件关闭时都显示「原样保留、禁止外发」警告。

        两种未处理情形：①关 OCR→文档内嵌照片不脱敏；②关扫描件→PDF 扫描页
        不脱敏（独立图片直接不进产物）。任一成立就警告，默认态（OCR 开、
        扫描件关）也必须让用户看见——此前只在关 OCR 时显示，默认态无提示。
        """
        unsafe = (not self.ck_ocr.isChecked()
                  or not self.ck_process_scans.isChecked())
        self.lb_embedded_warn.setVisible(bool(unsafe))


    def _on_ocr_toggled(self, checked: bool) -> None:
        """r447：OCR 总开关联动扫描件/文字版开关，并刷新风险警告。"""
        if not checked:
            self.ck_process_scans.setChecked(False)
            self.ck_process_scans.setEnabled(False)
            self.ck_ocr_sidecar.setChecked(False)
            self.ck_ocr_sidecar.setEnabled(False)
            self.ck_ocr_sidecar_images.setChecked(False)
            self.ck_ocr_sidecar_images.setEnabled(False)
        else:
            self.ck_process_scans.setEnabled(True)
            self.ck_ocr_sidecar.setEnabled(True)
            self.ck_ocr_sidecar_images.setEnabled(True)
        self._refresh_embedded_warning()


    def _toggle_pause(self) -> None:
        """r352：切换暂停/恢复。挂起运行中子进程，方便临时用电脑。"""
        if self._pause_flag is None or self._worker is None:
            return
        if self._pause_flag.is_set():
            self._pause_flag.clear()
            self.btn_pause.setText("暂停")
            self.btn_pause.setToolTip("挂起运行中的脱敏子进程，电脑可临时他用；大批量分片模式可用。")
            self._log("已恢复脱敏。")
        else:
            self._pause_flag.set()
            self.btn_pause.setText("恢复")
            self.btn_pause.setToolTip("恢复已暂停的脱敏，子进程从挂起点继续。")
            self._log("已暂停：脱敏子进程已挂起，电脑可临时他用；再点「恢复」继续。")


    def _cancel(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            # r352：若正处于暂停态，先解除，避免取消请求被暂停等待阻塞。
            if self._pause_flag is not None:
                self._pause_flag.clear()
                self.btn_pause.setText("暂停")
            self.btn_cancel.setEnabled(False)
            # r111：取消语义升级为「撤回未开始 + 尽快中断运行中」。
            # 未开始的文件直接撤回；运行中的 PDF 会在**当前页 OCR 完成后**
            # 中断（页边界，通常数秒）、不产出该文件；docx/图片等秒级类型
            # 在文件边界停止。不再无脑等整个文件跑完。
            self._log("已请求取消：未开始的文件已撤回；运行中的 PDF 将在当前页完成后中断（不产出）。")


    def _clear_list(self) -> None:
        """r85：清空列表的联动保护。

        脱敏运行中清空列表只清除控件内容——已提交到管线的任务仍会处理完
        （保证输出与映射表一致性，否则中途丢弃会产生半成品输出）。
        900 文件场景下用户因此误以为「取消/清空都无效」，这里给出明确
        二次确认与操作指引，避免困惑。
        """
        if self._worker is not None:
            ret = QMessageBox.question(
                self, "脱敏进行中",
                "脱敏正在运行。清空列表不会停止已提交的任务\n"
                "（为保证输出一致性，已开始的文件会处理完）。\n\n"
                "如需停止，请点「取消」，未开始的文件会被撤回。\n"
                "仍要清空列表吗？",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if ret != QMessageBox.Yes:
                return
        self.list_widget.clear()
        # r359：清空后进度条应回到隐藏态（运行中由 btn_run 禁用保持可见）。
        self._sync_page_progress_visible()
