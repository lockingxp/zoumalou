"""MainWindow Audit Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

审计页与离线完整性清单。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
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


class MainWindowAuditMixin:

    def _pick_audit_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "选择脱敏输出根目录")
        if d:
            self.ed_audit_inputs.setText(d)


    # —— r616：双视图模式（精简 1024×560 / 完整 1180×800）——


    def _refresh_config_summary(self) -> None:
        """精简模式：右侧「当前配置摘要」面板——展示策略/NER/实体类型/关键选项。

        完整模式此面板隐藏（三 box 直接平铺，不需要摘要）。
        """
        lb = getattr(self, "_lb_config_summary", None)
        if lb is None:
            return
        if self._view_mode != "compact":
            lb.hide()
            return
        from .config import DEFAULT_ENABLED
        try:
            ner_combo = getattr(self, "cb_ner", None)
            ner_label = ""
            if ner_combo is not None:
                txt = ner_combo.currentText()
                ner_label = txt.split("（")[0] if "（" in txt else txt
        except Exception:
            ner_label = "未知"
        n_types = sum(1 for ck in self.ck_types.values() if ck.isChecked())
        n_default = len(DEFAULT_ENABLED)
        ocr = "开" if self.ck_ocr.isChecked() else "关"
        mask_char = self.ed_mask_char.text() or "＊"
        strategy = "假名" if self._strategy_data.get(
            self._strategy_buttons.checkedButton(), "pseudonym") == "pseudonym" else "遮罩"
        lines = [
            "策略：%s    遮罩字符：%s" % (strategy, mask_char),
            "NER：%s    OCR：%s" % (ner_label, ocr),
            "实体类型：%d/%d 类已启用（默认 %d 类）" % (n_types, len(self.ck_types), n_default),
            "映射表：%s" % ("生成" if self.ck_write_mapping.isChecked() else "不生成"),
        ]
        lb.setText("\n".join(lines))
        lb.show()


    def _apply_view_mode(self, mode: str) -> None:
        """切换视图模式：只改容器与窗口尺寸，控件实例/勾选状态/业务读取全部不变。

        精简模式：cfg_widget 直接驻留 split 左栏（零滚动），详细配置三个 box
        reparent 进弹窗；完整模式：cfg_widget 回到 _cfg_scroll，三个 box 回主布局。
        """
        self._view_mode = mode
        compact = (mode == "compact")
        root = getattr(self, "_redact_root", None)
        if root is not None:
            root.setSpacing(4 if compact else 10)
            if compact:
                root.setContentsMargins(8, 4, 8, 4)
            else:
                root.setContentsMargins(8, 12, 8, 12)
        btn = getattr(self, "_btn_view_mode", None)
        if btn is not None:
            btn.setText("完整模式 ▸" if compact else "精简模式 ◂")
            btn.setToolTip(
                "当前：精简模式（1024×560，零滚动）。点此切换到完整模式（1180×800）。"
                if compact else
                "当前：完整模式（1180×800，设置区可滚动）。点此切换到精简模式（1024×560）。")

        # 必须先完成 reparent 再设尺寸：否则 Qt 仍按旧布局的 minimumSizeHint
        # 顶住新尺寸（实测完整→精简切回时被顶到 612 而非 560）。
        split = getattr(self, "_cfg_split", None)
        cfg_widget = getattr(self, "_cfg_widget", None)
        if split is None or cfg_widget is None:
            return

        # cfg_widget 两模式都常驻 split：完整模式 1180×800 本就能容纳全部
        # 设置，无需滚动容器（原 _cfg_scroll 是历史兜底，保留实例但不挂载）。
        # 若首次调用时它还在 scroll 里，先摘下再挂进 split。
        cfg_scroll = getattr(self, "_cfg_host_scroll", None)
        if cfg_scroll is not None and cfg_scroll.widget() is cfg_widget:
            cfg_scroll.takeWidget()
        if cfg_widget.parent() is not split:
            cfg_widget.setParent(None)
            split.addWidget(cfg_widget)
            split.setStretchFactor(0, 0)
            split.setStretchFactor(1, 1)
        cfg_widget.show()
        self._reparent_detail_boxes(compact)
        if hasattr(self, "_reparent_review_boxes"):
            self._reparent_review_boxes(compact)
        self._refresh_config_summary()

        # 激活布局，让 minimumSizeHint 按新内容重算，再设尺寸约束。
        lay = self.layout()
        if lay is not None:
            lay.activate()
        if compact:
            self.setMinimumSize(0, 0)
            self.setMaximumSize(1024, 560)
            self.resize(1024, 560)
        else:
            self.setMinimumSize(1000, 700)
            self.setMaximumSize(16777215, 16777215)
            self.resize(1180, 800)
        self._settings.setValue("view_mode", mode)


    def toggle_view_mode(self) -> None:
        """一键切换：精简 ↔ 完整。"""
        nxt = "compact" if self._view_mode == "full" else "full"
        self._apply_view_mode(nxt)


    def _open_detail_config(self) -> None:
        """精简模式：弹出 NER / 处理选项 / 实体类型设置（弹窗内可滚动）。"""
        dlg = getattr(self, "_detail_dlg", None)
        if dlg is None:
            dlg = QDialog(self)
            dlg.setWindowTitle("详细配置（NER / 处理选项 / 实体类型）")
            dlg.resize(900, 640)
            outer = QVBoxLayout(dlg)
            outer.setContentsMargins(10, 10, 10, 10)
            sa = QScrollArea()
            sa.setWidgetResizable(True)
            sa.setFrameShape(QFrame.NoFrame)
            host = QWidget()
            lay = QVBoxLayout(host)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(8)
            sa.setWidget(host)
            outer.addWidget(sa)
            row = QHBoxLayout()
            btn_close = QPushButton("完成")
            btn_close.clicked.connect(dlg.accept)
            row.addStretch(1)
            row.addWidget(btn_close)
            outer.addLayout(row)
            self._detail_dlg = dlg
            self._detail_scroll = sa
            self._detail_layout = lay
        dlg.exec()


    def _reparent_detail_boxes(self, compact: bool) -> None:
        """把三个 box 在「详细配置弹窗」与「主界面 cfg 网格」间搬运。"""
        lay = getattr(self, "_cfg_layout", None)
        if lay is None:
            return
        boxes = (self._box_ner, self._box_options, self._box_types)
        if compact:
            if getattr(self, "_detail_layout", None) is None:
                # 预建弹窗（不 exec），仅为拿到承载布局。
                self._open_detail_config_host_only()
            host_lay = self._detail_layout
            for b in boxes:
                if b.parent() is self._cfg_widget:
                    b.setParent(None)
                if b.parent() is not host_lay.parentWidget():
                    host_lay.addWidget(b)
            btn = getattr(self, "_btn_detail", None)
            if btn is not None:
                if btn.parent() is not self._cfg_widget:
                    lay.addWidget(btn, 1, 0, 1, 2)
                btn.show()
        else:
            for b in boxes:
                if b.parent() is getattr(self, "_detail_host", None):
                    b.setParent(None)
                if b.parent() is self._cfg_widget:
                    lay.removeWidget(b)
            # 完整模式：ner 占 (0,1)，先摘掉精简模式的「详细配置」按钮。
            btn = getattr(self, "_btn_detail", None)
            if btn is not None:
                if btn.parent() is self._cfg_widget:
                    lay.removeWidget(btn)
                btn.setParent(None)
                btn.hide()
            lay.addWidget(self._box_ner, 0, 1)
            lay.addWidget(self._box_options, 1, 0, 1, 2)
            lay.addWidget(self._box_types, 2, 0, 1, 2)


    def _open_detail_config_host_only(self) -> None:
        """只构建弹窗宿主（不 exec）——供 _reparent_detail_boxes 取布局。"""
        dlg = QDialog(self)
        dlg.setWindowTitle("详细配置（NER / 处理选项 / 实体类型）")
        dlg.resize(900, 640)
        outer = QVBoxLayout(dlg)
        outer.setContentsMargins(10, 10, 10, 10)
        sa = QScrollArea()
        sa.setWidgetResizable(True)
        sa.setFrameShape(QFrame.NoFrame)
        host = QWidget()
        lay = QVBoxLayout(host)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        sa.setWidget(host)
        outer.addWidget(sa)
        row = QHBoxLayout()
        btn_close = QPushButton("完成")
        btn_close.clicked.connect(dlg.accept)
        row.addStretch(1)
        row.addWidget(btn_close)
        outer.addLayout(row)
        self._detail_dlg = dlg
        self._detail_scroll = sa
        self._detail_host = host
        self._detail_layout = lay

    # —— r534：假名样式按钮的动态标签 ——
    _STYLE_COLOR_LABELS = {"#FF0000": "红", "#0000FF": "蓝", "#008000": "绿",
                           "#800080": "紫", "#FFA500": "橙"}


    def _style_button_label(self) -> str:
        """按当前 _pseudonym_style 生成按钮文本（三页共用）。"""
        s = self._pseudonym_style
        if not s:
            return "假名样式…（全关）"
        parts = []
        if s.get("bold"):
            parts.append("粗")
        if s.get("underline"):
            parts.append("下划线")
        if s.get("italic"):
            parts.append("斜体")
        c = self._STYLE_COLOR_LABELS.get(str(s.get("color") or "").upper())
        if c:
            parts.append(c)
        return ("假名样式…（%s）" % "·".join(parts)) if parts else "假名样式…（全关）"


    def _refresh_style_buttons(self) -> None:
        """三页「假名样式…」按钮统一刷新为当前样式摘要。"""
        label = self._style_button_label()
        for attr in ("btn_pseudonym_style", "btn_pseudonym_style_restore",
                     "btn_pseudonym_style_review"):
            btn = getattr(self, attr, None)
            if btn is not None:
                btn.setText(label)


    def _install_tooltips(self) -> None:
        """集中式悬浮说明（r348）：为所有功能控件补齐 tooltip。

        背景：逐个控件 setToolTip 分散在 5 个 tab 的构建函数里，既易漏又难审计；
        这里按控件文本一次覆盖全部功能位，新增控件若漏配可由 tooltip 审计脚本发现。
        只处理有可见文本的功能控件，跳过 Qt 内部滚动条/表格角按钮。
        """
        tips = {
            # —— 脱敏页：文件与按钮 ——
            "禁止联网":
                "向 Windows 防火墙添加出站阻止规则，从系统层面禁止本程序"
                "联网（完全离线的兜底保障）；需管理员权限，可随时恢复。",
            "添加文件": "选择单个文件加入待处理队列；支持批量多选。",
            "添加文件夹": "选择文件夹加入队列，自动递归子目录。",
            "移除选中": "从队列移除当前选中的文件，不删除磁盘原文件。",
            "清空": "清空待处理队列（不删除磁盘文件）。",
            # r353（Z-0045）：划词补标。
            "划词补标（PDF）": "打开 PDF 版式渲染图，按住左键拖选取词，一键并入强制脱敏词库；扫描件无文字层请手工录入。",
            "打开剪贴板脱敏": "打开剪贴板工具：对剪贴板文本就地脱敏，不落盘、不联网。",
            "开始脱敏": "按当前策略与实体类型处理队列全部文件，产物写到源文件夹同级。",
            # r352：暂停/恢复按钮（文本随状态切换，两个态都注册）。
            "暂停": "挂起运行中的脱敏子进程，电脑可临时他用；大批量分片模式可用。",
            "恢复": "恢复已暂停的脱敏，子进程从挂起点继续。",
            "全选": "勾选全部实体类型（包括日期/金额等默认关闭项）。",
            "全不选": "取消勾选全部实体类型。",
            "仅默认启用": "恢复为产品默认启用项，符合执法案卷流转口径。",
            "展开调整 ▸": "展开实体类型的逐项细调（按类型分别指定策略）。",
            # —— 脱敏页：策略单选 ——
            "假名替换（全案一致，可还原）": "用假名替换实体，同批同原文同假名；凭加密映射表可还原，供内部核对。",
            "等长遮罩（保留版式，不可还原）": "用等长遮罩字符替换，保留原版式；底层原文已删除，不可还原。",
            "混合脱敏（姓名假名 / 证件号遮罩）": "按类型分别处理：姓名用假名、证件号等用等长遮罩（per_type 策略）。",
            "公示隐名（保留姓氏＋某，不可还原）": "上网文书公开口径：当事人保留姓氏、名字以某替代，不可还原；对应 public_doc 预设。",
            # —— 脱敏页：NER 与选项 ——
            "递归子目录": "处理文件夹时是否递归其子目录，默认开启。",
            "启用 OCR（扫描件/图片）": "对扫描 PDF 与图片启用 OCR 识别后再脱敏；较慢但可处理无文本层文件。",
            "清理文档属性（作者等）": "删除文档元数据中的作者/单位等属性，防止批量替换残留的敏感信息泄漏。",
            "doc 走本机 WPS/Word 转换": "调用本机 Office 转换 doc 格式；核心功能不依赖此项，默认关闭。",
            "生成映射表（可还原）": "开启后落盘加密映射表，凭密码可还原原文；默认关闭，产物不可还原。",
            # —— 还原页 ——
            "浏览文件夹…": "选择待还原的文件夹（还原页）。",
            "浏览文件…": "选择待还原的单个文件（还原页）。",
            "载入映射表": "选择脱敏时生成的加密映射表 .map，供还原使用。",
            "开始还原": "凭映射表与密码把脱敏稿还原为原文；仅供内部核对，产物即原文不可外发。",
            # —— 审计页 ——
            "开始审计": "扫描脱敏产物中的原文残留与漏网实体，确认脱敏稿真的干净。",
            "生成完整性清单": "为产物生成文件哈希清单，便于交付后核验文件未被改动。",
            "校验完整性清单": "按已有清单复算哈希，检查产物是否被改动。",
            # —— 复核页 ——
            "全部设为保留": "把当前复核列表中的候选全部标记为保留（不脱敏）。",
            "导出复核记录": "导出人工复核决策为 JSON，供留痕或后续统计。",
            "导出复核稿": "导出复核稿并生成加密映射表，须填写复核密码。",
            "生成 AI 建议": "用本地规则与可选 jieba 分词为候选生成假名建议，全程离线。",
            "批量设为同一代号": "选中多行后统一指定假名代号，批量裁决同类实体。",
            "撤销": "撤销上一步复核裁决（仅本会话内有效）。",
            "重做": "重做已撤销的复核裁决。",
            "添加补录": "把手动填写的漏识别实体补录进复核清单。",
            "删除选中": "从复核清单删除选中的补录条目。",
            # 通用文件选择按钮（同一按钮在多处复用，具体用途看相邻标签）
            "选择…": "打开文件选择对话框，选取对应的文件或映射表。",
            "浏览…": "打开文件/文件夹选择对话框，选取对应路径。",
            "保存进度": "把当前复核决策保存到本机文件（只记决策，绝不含原文）。",
            "恢复进度": "从本机进度文件恢复上次的复核决策。",
        }
        # 输入框按其 placeholder 给悬浮说明（placeholder 被挤窄时 tooltip 仍可读）
        field_tips = {
            "待还原的文件或文件夹路径，多个用分号隔开": "填写脱敏稿路径，多个用英文分号分隔；或用「浏览…」选择。",
            "选择脱敏输出的 脱敏映射表.map": "选择脱敏时生成的加密映射表，用于复核与导出复核稿。",
            "原始待脱敏源（文件夹或文件），用于重跑生成复核稿": "指向脱敏前的原始文件，用于导出复核稿时重建映射关系；须与脱敏稿对应。",
            "选中多行后填写统一代号，如「某某甲」": "给复核列表中选中的多行统一指定假名代号，再点「批量设为同一代号」。",
            "源文件中真实存在的文本（如漏识别的人名 / 地址片段）": "手动补录引擎漏识别的实体原文；仅存在于本批复核，不改动源文件。",
            "留空 = 按类型自动生成假名；填写 = 自定义替换值": "留空由引擎按实体类型生成假名；填写则使用你指定的替换值。",
        }
        from PySide6.QtWidgets import QAbstractButton
        for obj in self.findChildren(QObject):
            if not isinstance(obj, (QAbstractButton, QLineEdit)):
                continue  # 跳过 QLayout 等无 toolTip 方法的对象
            if not obj.isEnabled() or obj.toolTip().strip():
                continue
            if isinstance(obj, QAbstractButton):
                text = obj.text().strip()
                if text in tips:
                    obj.setToolTip(tips[text])
            elif isinstance(obj, QLineEdit):
                ph = obj.placeholderText().strip()
                if ph in field_tips:
                    obj.setToolTip(field_tips[ph])
        # 明确语义的少数控件用实例属性精准补（避免同名按钮误伤）
        for attr, tip in (
            ("cb_pdf_mode", "PDF 处理模式：真清洗删除底层文本（默认）；光栅化整页转图最彻底；覆盖层只叠白块、底层原文仍在，勿用于敏感分发。"),
            ("sp_pdf_dpi", "光栅化分辨率；自动按内存选择，一般无需调整，调高会显著增大体积。"),
            ("cb_manual_type", "选择要补录的实体类型，配合下方原文与替换值添加补录项。"),
            ("cb_review_progress", "勾选后允许保存/恢复复核进度；文件只记决策、绝不含原文或默认假名。"),
            ("ed_restore_map", "选择脱敏时生成的加密映射表 .map 文件；与密码配套使用。"),
            ("ed_restore_pwd", "映射表加密密码，至少 8 位且含字母与数字。"),
            ("ed_audit_password", "映射表加密密码，用于审计时载入映射表扫描原文残留。"),
        ):
            obj = getattr(self, attr, None)
            if obj is not None and not obj.toolTip().strip():
                obj.setToolTip(tip)
        # 剩余的密码框（复核页）与「模式：」下拉：按类型 + 相邻语义兜底
        for obj in self.findChildren(QObject):
            if not isinstance(obj, (QLineEdit, QComboBox)) or obj.toolTip().strip():
                continue
            if type(obj).__name__ == "qt_spinbox_lineedit":
                continue
            if isinstance(obj, QLineEdit) and obj.echoMode() == QLineEdit.Password:
                obj.setToolTip("映射表加密密码，至少 8 位且含字母与数字。")
            elif isinstance(obj, QComboBox):
                obj.setToolTip("选择处理模式；具体选项含义见各项文字。")
        # r349：统一折行后处理——中文无空格，Qt 无法在 QSS max-width 内自动断行，
        # 长单行会把 tooltip 撑宽、在窗口右缘被裁（截图证实）。按 24 字宽在标点处
        # 优先断行，保证任意 tooltip 都不会长出屏幕。已有 \n 的段落分别处理。
        for obj in self.findChildren(QObject):
            tip = getattr(obj, "toolTip", lambda: "")()
            if not tip:
                continue
            lines = []
            for para in tip.split("\n"):
                while len(para) > 24:
                    cut = self._tip_break_at(para, 24)
                    lines.append(para[:cut])
                    para = para[cut:].lstrip()
                if para:
                    lines.append(para)
            folded = "\n".join(lines)
            if folded != tip:
                obj.setToolTip(folded)





    @staticmethod
    def _tip_break_at(text: str, width: int) -> int:
        """返回 tooltip 折行断点：优先最后一个标点/空格，否则硬切 width。"""
        for punct in ("；", "，", "。", "、", "：", "；", " "):
            pos = text.rfind(punct, 0, width + 1)
            if pos >= width // 2:  # 断点不能太靠前，否则出现极短行
                return pos + 1
        return width

    # ------------------------------------------------------------ 脱敏页


    def _audit(self) -> None:
        from .audit import audit_verify

        d = self.ed_audit_inputs.text().strip()
        if not d or not os.path.isdir(d):
            QMessageBox.information(self, "提示", "请填写脱敏输出的根目录")
            return
        if self._worker is not None:
            return
        # r409：audit_verify 含全目录重扫描（IO+引擎），主线程跑会冻结 UI——
        # 迁入 Worker；参数在主线程取快照，日志经 logLine 信号回传。
        if hasattr(self, "btn_integrity_create"):
            self.btn_integrity_create.setEnabled(False)
            self.btn_integrity_verify.setEnabled(False)
        self.btn_audit.setEnabled(False)
        self.audit_log.clear()
        # 新审计开始：上一轮报告与门禁判定全部失效（结果须与审计一一对应）。
        # J-0291：旧报告移入 _prev（会话内对比用），不落盘零明文风险。
        self._prev_audit_report = getattr(self, "_last_audit_report", None)
        self._last_audit_report = None
        self._release_gate = None
        self.audit_log.append(f"[audit] 审计目录：{d}")
        password = self.ed_audit_password.text()
        whitelist = [w.strip() for w in self.ed_audit_whitelist.text().split(",")
                     if w.strip()]

        def fn(log, progress, cancel, page_progress=None):
            return audit_verify(
                d, password=password, whitelist_words=whitelist,
                no_run=True, log=log,
            )

        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self.audit_log.append)
        w.finishedWith.connect(self._audit_done)
        w.failed.connect(self._audit_failed)
        self._worker = w
        self._retired_workers.append(w)
        w.start()








    def _audit_done(self, report) -> None:
        self._release_worker()
        self._last_audit_report = report
        self.audit_log.append("")
        self.audit_log.append(report.render())
        # r401/r405：摘要带上「无法判定」计数——passed=False 时用户需要
        # 区分是真泄漏、重扫描遗漏、还是抽取失败须人工复核。
        QMessageBox.information(self, "审计完成",
                                f"通过={report.passed}，真泄漏={report.total_true}，"
                                f"重扫描遗漏={report.re_scan_hits}，"
                                f"无法判定={len(report.unverifiable)}")
        self.btn_audit.setEnabled(True)
        if hasattr(self, "btn_integrity_create"):
            self.btn_integrity_create.setEnabled(True)
            self.btn_integrity_verify.setEnabled(True)


    def _audit_diff_last(self) -> None:
        """J-0291：本次审计 vs 会话内上一次审计（整改复测闭环，零明文）。"""
        from .audit_proof import diff_reports

        prev = getattr(self, "_prev_audit_report", None)
        curr = getattr(self, "_last_audit_report", None)
        if prev is None or curr is None:
            QMessageBox.information(
                self, "提示", "须在本会话内审计两次后才能对比"
                "（当前对比的是最近两次结果）。")
            return
        d = diff_reports(prev, curr)
        self.audit_log.append("")
        self.audit_log.append("[对比] 最近两次审计（整改复测）：")
        self.audit_log.append(
            "  泄漏：解决 %d，新增 %d，持续 %d（改进=%s）"
            % (d["leaks_resolved"], d["leaks_new"], d["leaks_persist"],
               "是" if d["improved"] else "否"))
        self.audit_log.append(
            "  计数变化字段：%s" % ("、".join(d["changed_fields"])
                                    if d["changed_fields"] else "无"))
        for k in ("files_checked", "leaks_total", "whitelist_total",
                  "re_scan_total", "unverifiable_total"):
            self.audit_log.append(
                "  %s：%s → %s" % (k, d["prev_counts"][k],
                                   d["curr_counts"][k]))
        QMessageBox.information(
            self, "审计报告对比",
            "泄漏：解决 %d / 新增 %d / 持续 %d；%s"
            % (d["leaks_resolved"], d["leaks_new"], d["leaks_persist"],
               "整改有效" if d["improved"] else "未见改善，须复核整改措施"))


    def _audit_failed(self, tb: str) -> None:
        self._release_worker()
        self.audit_log.append(tb)
        last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
        QMessageBox.critical(self, "审计出错", last)
        self.btn_audit.setEnabled(True)
        if hasattr(self, "btn_integrity_create"):
            self.btn_integrity_create.setEnabled(True)
            self.btn_integrity_verify.setEnabled(True)


    def _audit_gate_build(self) -> None:
        """J-0273：按文档级口径判定上一次审计结果（任一残留/不可判定 → 不合格）。"""
        from .audit_gate import ReleaseGate, document_verdicts

        report = getattr(self, "_last_audit_report", None)
        if report is None:
            QMessageBox.information(self, "提示", "请先「开始审计」，再生成门禁判定。")
            return
        gate = ReleaseGate(document_verdicts(report))
        self._release_gate = gate
        self.audit_log.append("")
        self.audit_log.append("[门禁] 文档级判定（任一残留/不可判定 → 该文档不合格）：")
        for v in gate.verdicts:
            state = "合格" if v.passed else "不合格"
            pages = "，%d 页" % v.pages if v.pages >= 0 else ""
            self.audit_log.append(
                "  %s（%s%s）：泄漏 %d，重扫描 %d，不可判定 %s → %s"
                % (os.path.basename(v.file), v.file_ext or "(无扩展名)", pages,
                   v.leaks, v.re_scan, "是" if v.unverifiable else "否", state))
        s = gate.summary()
        self.audit_log.append(
            "[门禁] 汇总：文档 %d/%d 合格，泄漏合计 %d，重扫描合计 %d，"
            "不可判定 %d，PDF 渲染复核待确认 %d 份，发布门禁%s"
            % (s["docs_pass"], s["docs_total"], s["leaks_total"],
               s["re_scan_total"], s["unverifiable_total"],
               s["pdf_render_pending"], "通过" if s["release_ready"] else "未通过"))
        QMessageBox.information(
            self, "文档级门禁",
            "合格 %d/%d 份；PDF 渲染复核待确认 %d 份；发布门禁%s。"
            % (s["docs_pass"], s["docs_total"], s["pdf_render_pending"],
               "通过" if s["release_ready"] else "未通过"))


    def _audit_gate_acknowledge(self) -> None:
        """J-0273：逐份确认 PDF 渲染页人工复核完成（文本抽取通过 ≠ 渲染层无残留）。"""
        gate = getattr(self, "_release_gate", None)
        if gate is None:
            QMessageBox.information(self, "提示", "请先「生成门禁判定」。")
            return
        pending = gate.render_pending
        if not pending:
            QMessageBox.information(
                self, "提示", "没有待确认的 PDF 渲染复核（全部已确认或本批无 PDF 产物）。")
            return
        names = [os.path.basename(v.file) for v in pending]
        sel, ok = QInputDialog.getItem(
            self, "渲染复核确认",
            "选择已完成人工渲染页复核的 PDF（逐份确认）：",
            names, 0, False)
        if not ok:
            return
        gate.acknowledge_render(pending[names.index(sel)].file)
        self.audit_log.append("[门禁] 渲染复核已确认：%s（剩余待确认 %d 份）"
                              % (sel, len(gate.render_pending)))
        if gate.release_ready:
            self.audit_log.append("[门禁] 发布门禁通过：全部文档合格且渲染复核已完成。")
            QMessageBox.information(
                self, "发布门禁", "通过：全部文档合格且 PDF 渲染复核已完成。")


    def _audit_export_proof(self) -> None:
        """J-0285：导出审计证明文件（指纹+分类计数+门禁结论，零明文 JSON）。"""
        from .audit_proof import build_proof, write_proof

        report = getattr(self, "_last_audit_report", None)
        if report is None:
            QMessageBox.information(self, "提示", "请先「开始审计」，再导出证明文件。")
            return
        gate = getattr(self, "_release_gate", None)
        default_name = time.strftime("审计证明_%Y%m%d_%H%M%S.json")
        path, _ = QFileDialog.getSaveFileName(
            self, "导出审计证明文件", default_name,
            "JSON 证明文件 (*.json);;所有文件 (*)")
        if not path:
            return
        proof = build_proof(report, gate=gate,
                            created=time.strftime("%Y-%m-%d %H:%M:%S"))
        write_proof(proof, path)
        n_docs = len(proof["documents"])
        self.audit_log.append(
            "[证明] 已导出：%s（文档 %d 份，门禁%s生成，发布结论 %s）"
            % (os.path.basename(path), n_docs,
               "已" if gate is not None else "未",
               "通过" if proof["release_ready"] else
               ("未通过" if gate is not None else "未判定")))
        QMessageBox.information(
            self, "审计证明文件",
            "已导出：%s\n文档 %d 份；零明文（路径只出指纹），"
            "可用「生成完整性清单」复算核对。"
            % (path, n_docs))

    # -------------------------------------------------- 离线完整性清单（r152）


    def _integrity_dir(self) -> str:
        """取审计页的输出目录并校验；无效时提示并返回空串。"""
        d = self.ed_audit_inputs.text().strip()
        if not d or not os.path.isdir(d):
            QMessageBox.information(self, "提示", "请先在上方填写脱敏输出的根目录")
            return ""
        return d


    def _integrity_create(self) -> None:
        """生成离线完整性清单（显式点击才执行，默认零行为）。

        r409：create_manifest 遍历全目录逐文件哈希，主线程跑会冻结 UI——迁 Worker。
        """
        from . import integrity

        d = self._integrity_dir()
        if not d:
            return
        if self._worker is not None:
            return
        self.btn_integrity_create.setEnabled(False)
        self.btn_integrity_verify.setEnabled(False)
        self.audit_log.append(f"[integrity] 正在生成清单：{d}")

        def fn(log, progress, cancel, page_progress=None):
            return integrity.create_manifest(d)

        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self.audit_log.append)
        w.finishedWith.connect(self._integrity_create_done)
        w.failed.connect(self._integrity_failed)
        self._worker = w
        self._retired_workers.append(w)
        w.start()


    def _integrity_create_done(self, result) -> None:
        from . import integrity

        self._release_worker()
        target, manifest = result
        s = manifest["summary"]  # type: ignore[index]
        self.audit_log.append("")
        self.audit_log.append("[integrity] 完整性清单已生成")
        self.audit_log.append(f"  路径：{target}")
        self.audit_log.append(f"  纳入文件数：{s['file_count']}")    # type: ignore[index]
        self.audit_log.append(f"  总字节数：{s['total_bytes']}")     # type: ignore[index]
        self.audit_log.append(f"  批次聚合哈希：{s['batch_digest']}")  # type: ignore[index]
        self.audit_log.append("  建议：把批次聚合哈希抄录到与产物分开保管的介质作外部信任锚点。")
        self.audit_log.append("  边界：" + integrity.DISCLAIMER)
        QMessageBox.information(
            self, "生成完成",
            f"已生成 {integrity.MANIFEST_FILENAME}\n"
            f"纳入 {s['file_count']} 个文件"  # type: ignore[index]
        )
        self.btn_integrity_create.setEnabled(True)
        self.btn_integrity_verify.setEnabled(True)


    def _integrity_verify(self) -> None:
        """复算校验完整性清单（显式点击才执行）。

        r409：verify_manifest 同样全目录重算哈希，迁 Worker。
        """
        from . import integrity

        d = self._integrity_dir()
        if not d:
            return
        if self._worker is not None:
            return
        self.btn_integrity_create.setEnabled(False)
        self.btn_integrity_verify.setEnabled(False)
        self.audit_log.append(f"[integrity] 正在校验清单：{d}")

        def fn(log, progress, cancel, page_progress=None):
            return integrity.verify_manifest(d)

        w = Worker(fn, self)
        w.finished.connect(self._on_worker_finished)
        w.logLine.connect(self.audit_log.append)
        w.finishedWith.connect(self._integrity_verify_done)
        w.failed.connect(self._integrity_failed)
        self._worker = w
        self._retired_workers.append(w)
        w.start()


    def _integrity_verify_done(self, report) -> None:
        self._release_worker()
        self.audit_log.append("")
        self.audit_log.append(report.render())
        QMessageBox.information(
            self, "校验完成",
            "一致（产物未被改动）" if report.passed else
            f"发现差异：改动 {len(report.changed)} / 新增 {len(report.added)}"
            f" / 缺失 {len(report.missing)}"
        )
        self.btn_integrity_create.setEnabled(True)
        self.btn_integrity_verify.setEnabled(True)


    def _integrity_failed(self, tb: str) -> None:
        self._release_worker()
        last = tb.splitlines()[-1] if tb.splitlines() else "未知错误"
        if "FileNotFoundError" in tb:
            self.audit_log.append("[integrity] 清单文件不存在，请先点「生成完整性清单」。")
            QMessageBox.information(self, "提示", "清单文件不存在，请先生成。")
        else:
            self.audit_log.append(f"[integrity] 失败：{last}")
            QMessageBox.critical(self, "完整性操作失败", last)
        self.btn_integrity_create.setEnabled(True)
        self.btn_integrity_verify.setEnabled(True)

    # ------------------------------------------------------------ 复核页（r102）
