"""MainWindow Tabs Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

各页签构建（脱敏/还原/审计/复核/关于）。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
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
    _asset_path,
    _dialog_button_row,
    _resolved_qss,
)


class MainWindowTabsMixin:

    def _build_redact_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        # r616：精简模式压缩间距（10→6、上下 12→6）省回约 36px，
        # 让 1024×560 窗口不被 minimumSizeHint 顶高；完整模式维持原值。
        root.setSpacing(4)
        root.setContentsMargins(8, 4, 8, 4)
        self._redact_root = root

        # r616：一句话提示与「禁止联网」按钮同行——按钮收窄为固定宽度，
        # 不再横贯整行（原实测 1162×34），给 560px 高窗口省回一行。
        header = QLabel("拖入文件/文件夹即可批量脱敏；完成后可在「还原」页凭映射表还原出原文。")
        header.setStyleSheet(_QSS_HINT)
        header.setWordWrap(True)
        # r534（2026-11-29 用户令）：醒目位置放「禁止本项目联网」——
        # 完全离线铁律的系统级兜底（Windows 防火墙出站规则阻止本 exe）。
        b_fw = QPushButton("禁止联网")
        b_fw.setStyleSheet(
            "QPushButton{background:#c0392b;color:#ffffff;font-weight:700;"
            "font-size:13px;padding:8px 10px;border:none;border-radius:6px;}"
            "QPushButton:hover{background:#a93226;}"
            "QPushButton:pressed{background:#8f2a20;}")
        b_fw.setFixedWidth(96)
        b_fw.clicked.connect(self._open_firewall_dialog)
        self.btn_firewall = b_fw   # 持实例属性，防 GC 级联销毁
        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(8)
        top_row.addWidget(header, 1)
        top_row.addWidget(b_fw, 0)
        root.addLayout(top_row)

        # 中部分栏：左=文件队列（队列本身就是拖放区），右=可滚动配置
        split = QSplitter(Qt.Horizontal)

        # —— 左栏：待处理文件（拖放区与列表合并） ——
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        g_files = QGroupBox("待处理文件（可直接拖入）")
        gv = QVBoxLayout(g_files)
        self.list_widget = DropListWidget()
        self.list_widget.pathsDropped.connect(self._add_paths)
        gv.addWidget(self.list_widget, 1)

        grid = QGridLayout()
        b_file = QPushButton("添加文件")
        b_dir = QPushButton("添加文件夹")
        b_del = QPushButton("移除选中")
        b_clear = QPushButton("清空")
        b_file.clicked.connect(self._pick_files)
        b_dir.clicked.connect(self._pick_dir)
        b_del.clicked.connect(self._remove_selected)
        b_clear.clicked.connect(self._clear_list)
        self.btn_clear = b_clear
        grid.addWidget(b_file, 0, 0)
        grid.addWidget(b_dir, 0, 1)
        grid.addWidget(b_del, 1, 0)
        grid.addWidget(b_clear, 1, 1)
        # r353（Z-0045）：版式划词补标——PDF 渲染图上拖选取词，一键进强制词库。
        b_mark = QPushButton("划词补标（PDF）")
        b_mark.clicked.connect(self._open_selection_mark)
        self.btn_selection_mark = b_mark   # 持实例属性，防 GC 级联销毁
        grid.addWidget(b_mark, 2, 0, 1, 2)
        gv.addLayout(grid)
        lv.addWidget(g_files, 1)

        # —— 左栏第二项：剪贴板纯文本脱敏（与「待处理文件」平级并列） ——
        # 粘贴 / 读剪贴板文字 → 脱敏 → 弹窗展示 + 自动回写剪贴板，保版式；
        # 不落盘、不生成映射表（不可还原，与「默认不生成映射表」口径一致）。
        g_clip = QGroupBox("剪贴板脱敏（纯文本 · 不落盘 · 不可还原）")
        cv = QVBoxLayout(g_clip)
        clip_hint = QLabel(
            "把剪贴板里的纯文本直接脱敏，结果弹窗展示并自动写回剪贴板；保留原换行/缩进/空格。\n"
            "不生成映射表，因此脱敏稿不可还原——请先确认再粘贴敏感内容。\n"
            "限制：无硬性字数上限（受内存限制）；启用「中文 NER」时超长文本会变慢，单次建议 ≤ 200 KB。")
        clip_hint.setWordWrap(True)
        clip_hint.setStyleSheet(_QSS_HINT)
        cv.addWidget(clip_hint)
        b_clip = QPushButton("打开剪贴板脱敏")
        b_clip.clicked.connect(self._open_clipboard_dialog)
        self.btn_clipboard = b_clip
        cv.addWidget(b_clip)
        lv.addWidget(g_clip, 0)  # 固定高度，不挤压文件列表

        split.addWidget(left)

        # —— 右栏：配置（r616 精简模式零滚动；完整模式用 QScrollArea 兜底） ——
        # 两个容器共用同一个 cfg_widget：切换模式时 reparent，控件实例不变。
        self._cfg_scroll = QScrollArea()
        self._cfg_scroll.setWidgetResizable(True)
        self._cfg_scroll.setFrameShape(QFrame.NoFrame)
        self._cfg_scroll.setMinimumWidth(460)
        cfg_widget = QWidget()
        self._cfg_widget = cfg_widget
        cfg_layout = QGridLayout(cfg_widget)
        # r138：这两处间距是水平滚动条的唯一来源。真实 Windows 平台实测：
        # 内容最小宽 874px、视口 869px，仅超 5px；而水平条一旦出现会吃掉
        # 约 17px 视口高度，又连锁触发垂直条（展开实体类型时明显）。
        # 右侧留白 8px 归零 + 网格间距 10→8，内容降到约 864px < 视口，
        # 水平条自然消失，垂直条也随之消失。滚动区保留作小窗口兜底，
        # 不改成 AlwaysOff——否则窄窗口下右列会被直接裁掉。
        cfg_layout.setContentsMargins(0, 0, 0, 0)
        cfg_layout.setSpacing(6)
        # r90 布局重排：改为「左栈 / 右栈」两列——
        #   左列 = 脱敏策略 + 处理选项（都是「怎么处理」）
        #   右列 = 中文 NER + 实体类型（都是「识别什么」）
        # 原布局的问题：处理选项 7 个复选框各占整行（右侧大片留白）、
        # 脱敏策略仅 2 行却与 6 行的 NER 框并排（下半留白）、
        # 实体类型横跨两列把左栏拉宽。现按语义分栈 + 内部网格化。
        # r616：三个 box 提升为实例属性，可在「精简/完整」两模式间 reparent，
        # 控件实例与勾选状态全程不变（业务层 _collect_config 零改动）。
        self._box_strategy = self._build_strategy_box()
        self._box_ner = self._build_ner_box()
        self._box_options = self._build_options_box()
        self._box_types = self._build_types_box()
        self._cfg_layout = cfg_layout
        # 精简模式：主界面只留策略框 + 详细配置入口；完整模式：入口隐藏、三 box 归位。
        self._btn_detail = QPushButton("详细配置…")
        self._btn_detail.setToolTip(
            "打开 NER / 处理选项 / 实体类型的完整设置（完整模式下这些设置直接显示在主界面）。")
        self._btn_detail.clicked.connect(self._open_detail_config)
        cfg_layout.addWidget(self._box_strategy, 0, 0, 1, 2)
        cfg_layout.addWidget(self._btn_detail, 1, 0, 1, 2)
        # r616：精简模式右侧空白填充——「当前配置摘要」面板展示关键状态。
        self._lb_config_summary = QLabel("")
        self._lb_config_summary.setWordWrap(True)
        self._lb_config_summary.setStyleSheet(
            "QLabel{background:#f0f2f5;border:1px solid #e0e3e8;"
            "border-radius:6px;padding:10px 12px;color:#1f2329;font-size:12px;}")
        self._lb_config_summary.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        cfg_layout.addWidget(self._lb_config_summary, 2, 0, 1, 2)
        cfg_layout.setColumnStretch(0, 1)
        cfg_layout.setColumnStretch(1, 1)
        # 行权重：不给任何行拉伸 → 各行按内容高度紧凑排列，
        # 纵向余量全部留给滚动区顶部（首屏优先显示高频项）
        cfg_layout.setRowStretch(0, 0)
        cfg_layout.setRowStretch(1, 0)
        cfg_layout.setRowStretch(2, 0)
        # r616：默认「精简模式」——cfg_widget 直接放进 split（零滚动）；
        # 完整模式由 _apply_view_mode reparent 回 _cfg_scroll。
        self._cfg_scroll.setWidget(cfg_widget)
        self._cfg_host_scroll = self._cfg_scroll
        QTimer.singleShot(0, self._reset_settings_scroll)

        split.addWidget(cfg_widget)
        self._cfg_split = split

        split.setStretchFactor(0, 0)   # 左栏固定宽度
        split.setStretchFactor(1, 1)   # 右栏弹性
        root.addWidget(split, 3)

        # 执行栏
        self.btn_run = QPushButton("开始脱敏")
        self.btn_run.setMinimumWidth(120)
        # r149：动态脱敏预览——选中单个文件时内存脱敏预览（不落盘），确认后导出
        self.btn_preview = QPushButton("预览")
        self.btn_preview.setMinimumWidth(90)
        self.btn_preview.setToolTip(
            "选中单个文件时，内存脱敏预览（不落盘），确认后导出。")
        # r352：暂停/恢复——大批量分片运行中临时挂起子进程，让出电脑。
        self.btn_pause = QPushButton("暂停")
        self.btn_pause.setMinimumWidth(90)
        self.btn_pause.setEnabled(False)
        self.btn_cancel = QPushButton("取消")
        self.btn_cancel.setMinimumWidth(90)
        self.btn_cancel.setEnabled(False)
        # r441：运行完毕后自动退出——批处理/还原/审计等主任务完成后关窗，
        # 适合无人值守或批量跑完即走；默认关（保持现状，不打扰交互用户）。
        self.ck_quit_on_done = QCheckBox("完成后退出")
        self.ck_quit_on_done.setToolTip(
            "勾选后，当前批处理跑完（成功或失败均算完毕）并关闭完成提示窗，"
            "程序自动退出。适合批量跑完即走；不勾选则保持界面。")
        self.btn_run.clicked.connect(self._run)
        self.btn_preview.clicked.connect(self._preview)
        self.btn_pause.clicked.connect(self._toggle_pause)
        self.btn_cancel.clicked.connect(self._cancel)
        hb = QHBoxLayout()
        hb.addWidget(self.btn_run)
        hb.addWidget(self.btn_preview)
        hb.addWidget(self.btn_pause)
        hb.addWidget(self.btn_cancel)
        hb.addWidget(self.ck_quit_on_done)
        hb.addStretch(1)
        root.addLayout(hb)

        self.progress = QProgressBar()
        self.progress.setTextVisible(True)
        self.progress.setFormat("%p%")
        root.addWidget(self.progress)

        # r80：第二个进度条——单 PDF 的逐页进度（仅处理 PDF 时活动）
        # r90：默认隐藏（不处理 PDF 时它永远显示「空闲」，白占一行高度），
        # 仅在队列里确有 PDF 时才显示。
        self.page_progress = QProgressBar()
        self.page_progress.setTextVisible(True)
        self.page_progress.setFormat("PDF 逐页进度（空闲）")
        self.page_progress.setValue(0)
        # r616：隐藏时不再保留占位高度——真实字体下该 18px 会把
        # 1024×560 精简窗口顶到 585（实测），PDF 页进出时的行跳由
        # 固定窗口尺寸吸收（精简模式窗口本来就是固定的）。
        self.page_progress.setVisible(False)
        root.addWidget(self.page_progress)

        # r354：取消「处理小结」面板——运行中恒定不变易误导（用户以为统计卡住），
        # 完成后由弹窗展示完整统计（进度信息已有进度条承担）。
        root.addSpacing(6)

        # 日志
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setFont(QFont("Consolas", 9))
        self.log.setMinimumHeight(0)
        self.log.setMaximumHeight(150)
        # r90：原先 stretch=1 让日志区吃掉全部垂直余量（截图里日志区
        # 占 1/4 高度却完全空白，配置区被压扁）。改为**默认收起**：
        # 运行前日志无内容 → 高度 0，把纵向空间全留给配置区；
        # 开始脱敏时自动展开。
        self.log.setVisible(False)
        root.addWidget(self.log, 0)

        return w

    # ------------------------------------------------------------ 配置分组


    def _reset_settings_scroll(self) -> None:
        """把设置区滚动位置归零并清除初始焦点（r90）。

        QScrollArea 会自动滚动到焦点控件——密码框位于 NER 框下部，于是
        设置区顶部（脱敏策略框）被裁掉，用户第一眼看不到「策略」选择。
        此处归零滚动位置，并把焦点交回窗口本身。
        """
        scroll = getattr(self, "_cfg_scroll", None)
        if scroll is not None:
            bar = scroll.verticalScrollBar()
            bar.setValue(0)
            scroll.setFocusPolicy(Qt.NoFocus)
        self.setFocus(Qt.OtherFocusReason)


    def _build_strategy_box(self) -> QGroupBox:
        """脱敏策略（r107：下拉改平铺单选）。

        原 QComboBox 只显示一行，其余三个选项被藏在折叠列表里（用户反馈
        不知道还有「公示隐名」等选项）；改为平铺单选按钮后四个策略一次
        可见、点选即切。遮罩字符只在「等长遮罩」下生效 → 联动禁用，
        避免用户看到永远不生效的输入框。
        """
        g = QGroupBox("脱敏策略")
        f = QFormLayout(g)
        # r473：策略增至 5 行——压缩行距与边距，保证配置区展开态不溢出
        # 1px 触发滚动条（r329 零滚动条守护）。
        f.setVerticalSpacing(2)
        f.setContentsMargins(8, 4, 8, 4)
        self._strategy_data = {}
        self._strategy_buttons = QButtonGroup(self)
        self._strategy_buttons.setExclusive(True)
        for label, data in (
            ("假名替换（全案一致，可还原）", "pseudonym"),
            ("等长遮罩（保留版式，不可还原）", "mask"),
            # r109：原标签「按类型分别配置」意义不明——实际是固定混合策略
            # （姓名/机构/地址类→假名，证号/账号类→遮罩），改写明实际效果。
            ("混合脱敏（姓名假名 / 证件号遮罩）", "per_type"),
            # r92：公示隐名（保留姓氏 + 某）。默认仍是 pseudonym，绝不改默认。
            ("公示隐名（保留姓氏＋某，不可还原）", "surname"),
            # r473：类型占位符（人名1/地址1/机构1…）。可读性优先，
            # 不等长版式会跳；.doc 二进制/OFD 在分发处 fail-closed 拒绝。
            # 文案刻意短——配置区零横向滚动守护（r329）对最小宽度敏感。
            ("类型占位符（人名1/地址1/机构1）", "placeholder"),
        ):
            rb = QRadioButton(label)
            if data == "pseudonym":
                rb.setChecked(True)
            self._strategy_data[rb] = data
            self._strategy_buttons.addButton(rb)
            f.addRow(rb)
        g.setToolTip(
            "假名替换＝去标识化，可凭映射表还原；等长遮罩不可逆但未做匿名化评价；"
            "公示隐名＝保留姓氏、其余逐字替换为「某」，同姓不同名会合并，不可还原；"
            "类型占位符＝「人名1/地址1/电话1/机构1」可读占位，不必严格等长"
            "（版式会跳，.doc 二进制/OFD 版式文档不支持，会拒绝处理）。\n"
            "各策略都不是《个人信息保护法》意义上的匿名化，对外公示前须人工复核，"
            "并另行处理肖像与印章。")
        self.ed_mask_char = QLineEdit("＊")
        self.ed_mask_char.setMaximumWidth(60)
        # r90 起：遮罩字符单独一行（策略平铺后不再与下拉挤同一行）
        row_mask = QHBoxLayout()
        row_mask.addWidget(QLabel("遮罩字符："))
        row_mask.addWidget(self.ed_mask_char)
        row_mask.addStretch(1)
        f.addRow(row_mask)
        # 联动：非 mask 策略时禁用遮罩字符输入
        self._strategy_buttons.buttonToggled.connect(self._sync_mask_enabled)
        self._sync_mask_enabled()
        return g


    def _strategy_value(self) -> str:
        """当前选中的脱敏策略（r107：平铺单选按钮组的取值，默认兜底假名）。"""
        btn = self._strategy_buttons.checkedButton()
        if btn is None:
            return "pseudonym"
        return self._strategy_data.get(btn, "pseudonym")


    def _sync_mask_enabled(self, *args) -> None:
        """仅「等长遮罩」策略下允许编辑遮罩字符（r90）。"""
        try:
            is_mask = self._strategy_value() == "mask"
        except Exception:
            is_mask = False
        self.ed_mask_char.setEnabled(is_mask)
        self.ed_mask_char.setToolTip(
            "" if is_mask else "仅「等长遮罩」策略使用遮罩字符")


    def _build_options_box(self) -> QGroupBox:
        """处理选项（r90 重排）。

        原实现把 7 个复选框各用 addRow 放一整行 → 每个复选框右侧都是
        大片空白，而 PDF 的两项参数又孤零零挂在下面。现改为：
          · 复选框排成 2 列网格（占满宽度、无空档）
          · PDF 相关项独立子分组（只在处理 PDF 时才有意义）
        """
        g = QGroupBox("处理选项")
        outer = QVBoxLayout(g)
        # r95：新增肖像处理下拉后，把分组间距从 8 压到 6，配合网格 4→2
        # 抵消新增一行，守住 r90 的零滚动布局（量化验证见收口报告）。
        # r138：再压到 4，给「实体类型」展开态多留约 4px 纵向余量。
        outer.setSpacing(4)
        # r465：文件/文件夹名称脱敏提到第一屏（用户指令：手写区 todo_input
        # 0-0006）——原藏在「高级选项」对话框里，用户不知道产物文件名已被
        # 脱敏、也无处一键关。放处理选项首位（首屏高频项），与高级对话框
        # 同一配置源（读点在 _collect_config，默认值仍出自 RedactConfig）。
        self.ck_redact_filenames = QCheckBox("文件/文件夹名称脱敏（默认开）")
        self.ck_redact_filenames.setChecked(bool(RedactConfig().redact_filenames))
        self.ck_redact_filenames.setToolTip(
            "对文件名/目录名里的敏感实体一并替换（与正文同一映射表，"
            "跨文件同原文同假名）。会改变输出路径，须重新定位产物；"
            "关闭后文件名保持原名（含明文敏感信息，请自行核查）。")
        self.ck_recursive = QCheckBox("递归子目录")
        self.ck_recursive.setChecked(True)
        self.ck_ocr = QCheckBox("启用 OCR（扫描件/图片识别）")
        self.ck_ocr.setChecked(True)
        self.ck_ocr.setToolTip(
            "OCR 是处理扫描页与独立图片的前提。关闭后扫描件不再识别、"
            "独立图片与扫描件开关会联动取消；文档内嵌图片将原样保留并在"
            "日志中明确警告（禁止外发）。")
        self.ck_meta = QCheckBox("清理文档属性（作者等）")
        self.ck_meta.setChecked(True)
        self.ck_com = QCheckBox("老式文档先转格式再脱敏（默认开）")
        self.ck_com.setChecked(bool(RedactConfig().use_com))
        self.ck_com.setToolTip(
            "旧版 .doc/.wps 先经本机 WPS/Word 转成新格式再脱敏，能处理内嵌照片。"
            "转换在独立子进程运行并带超时保护；本机无 Office 时自动回退原路径。"
            "\n产物格式（r535）：默认输出 .docx 现代格式；必须交付 .doc 原格式时，"
            "在配置文件设 doc_keep_legacy=true 转回原格式（原路径保留）。")
        # r447：用户重设格式开关口径——PDF/OFD 始终处理（不再暴露开关）；
        # 独立图片文件与 PDF 扫描页合并为一个「扫描件」开关，关 OCR 时联动
        # 取消。扫描件判定沿用 pdf_handler._has_text：文本层稀疏的页即扫描页，
        # 走光栅化+OCR 涂黑；文字页走文本层等长替换，不受此开关影响。
        self.ck_process_scans = QCheckBox("处理扫描件（独立图片 + PDF 扫描页）")
        self.ck_process_scans.setChecked(False)
        self.ck_process_scans.setToolTip(
            "勾选：独立图片文件与 PDF 中文本层稀疏的扫描页都做 OCR 识别并"
            "像素级涂黑（扫描页判定=无可复制文字的页）。\n"
            "取消勾选：独立图片不生成脱敏稿、不进产物；但 PDF 扫描页因不能"
            "单独删页，会原样留在脱敏稿中（含未脱敏图文、仅报告告警），"
            "这类产物禁止外发。\n"
            "文字型 PDF、OFD、Word 等文档始终处理，不受此开关影响。"
            "需先开启上方 OCR 开关；关闭 OCR 会自动取消本项。")
        # r447：内嵌图片/扫描页原样保留的显式警告——两种情况下产物都含
        # 未脱敏敏感信息，禁止外发（r446 已在实际产物写入时告警，这里前置）。
        self.lb_embedded_warn = QLabel(
            "⚠ 有未脱敏内容原样留在产物中（禁止外发），详见此项提示")
        self.lb_embedded_warn.setToolTip(
            "两种未处理情形：\n"
            "① 关闭 OCR：Word/PPT 等文档内嵌的照片（含证件信息）不脱敏；\n"
            "② 取消「处理扫描件」：PDF 扫描页不脱敏并原样留在产物中，"
            "独立图片则直接不进产物。\n"
            "请开启 OCR 并勾选扫描件后重跑，再对外提供。")
        self.lb_embedded_warn.setWordWrap(False)
        self.lb_embedded_warn.setStyleSheet("color: #b00;")
        self.lb_embedded_warn.setVisible(False)
        self.ck_ocr.toggled.connect(self._on_ocr_toggled)
        self.ck_process_scans.toggled.connect(
            lambda _checked: self._refresh_embedded_warning())
        # 初始化即按默认态求值（OCR 开、扫描件关 → 扫描页未处理 → 警告应显示）
        self._refresh_embedded_warning()
        # r92 P1：只检测 + 计数，不改动图像；放在所有 OCR 早退分支之前。
        # r125：网格行号改为按控件数动态推导，不再依赖「恰好补齐某一行」。
        self.ck_detect_seals = QCheckBox("报告疑似印章区域（只提示）")
        self.ck_detect_seals.setToolTip(
            "检测图片中疑似红色印章区域并计数，只写入报告、不改动图像；"
            "默认关闭。人脸处理是下方独立选项。")
        # r119/r125：扫描型 PDF 附带 OCR 文字版（默认关）。r125 起与独立图片
        # 彻底拆开——案卷图片多为证据材料，不需要逐张转文字。
        self.ck_ocr_sidecar = QCheckBox("扫描型 PDF 附带 OCR 文字版")
        self.ck_ocr_sidecar.setChecked(False)
        self.ck_ocr_sidecar.setToolTip(
            "扫描页脱敏稿是位图、不可检索；勾选后在脱敏稿旁再输出一个"
            "_脱敏_OCR.txt（OCR 识别文本，已按同一批脱敏结果处理），"
            "便于检索与摘录。写盘前会检查原文残留，发现高置信残留则不产出。"
            "默认关闭；文字页本身有文本层不重复导出。"
            "本开关只作用于扫描型 PDF，不影响独立图片。")
        # r125：独立图片的 OCR 文字版单独一个开关，默认关，与上面互不联动。
        self.ck_ocr_sidecar_images = QCheckBox("独立图片附带 OCR 文字版")
        self.ck_ocr_sidecar_images.setChecked(False)
        self.ck_ocr_sidecar_images.setToolTip(
            "案卷里的图片多为证据材料，一般不需要转成可检索文字；文字版是"
            "纯文本，多一份副本就多一份暴露面，故默认关闭。仅在确需检索"
            "图片上的文字时勾选。与「扫描型 PDF」开关互相独立。")
        # r140：GUI 的材料路由由「复选框」改为单下拉，同时表达三种状态
        # （关闭 / 自动判定 / 手动指定 27 类跨行业模板）。r138 修好零滚动条后
        # 展开态垂直余量只有 24px、offscreen 水平余量只有 8px，新增一行下拉
        # 必然把两根滚动条撑回来；替换同格复选框既不增加行数，也不增加控件数。
        self.cb_material_profile = QComboBox()
        # 与 r138 两个长下拉同口径：按最小内容长度算 minimumSizeHint，
        # 否则 27 个模板里最长的标签会把整列撑宽、触发水平滚动条。
        self.cb_material_profile.setMinimumContentsLength(16)
        self.cb_material_profile.setSizeAdjustPolicy(
            QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.cb_material_profile.addItem("关闭材料路由（默认）", "")
        self.cb_material_profile.addItem("自动判定（按文件名）", "__AUTO__")
        from . import material as _material

        for _sector in _material.sectors():
            self.cb_material_profile.insertSeparator(
                self.cb_material_profile.count())
            for _p in _material.list_profiles():
                if _p.sector != _sector:
                    continue
                _idx = self.cb_material_profile.count()
                self.cb_material_profile.addItem(
                    f"{_sector}｜{_p.label}", _p.key)
                self.cb_material_profile.setItemData(
                    _idx,
                    f"行业：{_sector}\n建议人工复核：{'、'.join(_p.focus[:3])}\n"
                    f"依据：{_p.basis}",
                    Qt.ToolTipRole,
                )
        self.cb_material_profile.setToolTip(
            "关闭=不启用材料路由（默认，产物与既有链路逐字节一致）；"
            "自动判定=按文件名套用 27 类跨行业模板；选具体模板=整批强制套用该类策略。\n"
            "模板只额外启用可选实体，绝不关闭任何默认脱敏类型（只增不减）。\n"
            "报告备注写明行业、建议人工复核字段与依据；复核项不保证自动覆盖。")
        # r136：金额 / 日期公式变形（用户拍板「全文同公式保比例」）。
        self.ck_formula_transform = QCheckBox("金额/日期公式变形（同公式保比例）")
        self.ck_formula_transform.setChecked(False)
        self.ck_formula_transform.setToolTip(
            "同一案卷内所有金额共用同一系数、所有普通日期共用同一整年平移量，"
            "保留金额比例与时间线间隔，便于脱敏后核对案情。开启后自动识别"
            "金额与日期；替换串严格等长，按原文精度四舍五入。"
            "与身份证联动的出生日期仍按既有规则保持身份一致。默认关闭。")
        # r95：肖像处理用三态下拉而非复选框——mask 会不可逆涂黑，
        # 误勾一次就可能毁掉正文，下拉能明确表达「选了哪种」。
        self.cb_face_mode = QComboBox()
        # r138：QComboBox 默认按**最长下拉项**算 minimumSizeHint（实测
        # 270px），单这一项就把左列撑宽。限制最小内容长度后文案仍完整
        # 显示，只在极窄窗口才省略，布局得以压缩。
        self.cb_face_mode.setMinimumContentsLength(16)
        self.cb_face_mode.addItem("关闭（默认，不检测人脸）", "off")
        self.cb_face_mode.addItem("只报告疑似人脸区域（不改图）", "report")
        self.cb_face_mode.addItem("报告并像素级涂黑（不可逆，可能盖住正文）", "mask")
        self.cb_face_mode.setToolTip(
            "随包 YuNet 模型（MIT，232KB），只检测人脸位置、不做身份识别，"
            "运行不联网。\n检测结果是「疑似」：可能漏检也可能误报，"
            "「0 处」不等于没有肖像；涂黑不可逆且可能盖住正文，"
            "对外公示前必须人工逐页复核。")

        grid = QGridLayout()
        # r138：两列复选框间距 14→10，再让出 4px，离屏/高分屏字体度量
        # 差异下也不触发水平滚动条。
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(2)
        # r466 修复：ck_ocr_sidecar / ck_ocr_sidecar_images 已移入下方
        # g_ocr 的 side_row（r447「OCR 开关集中一处」），不再进主网格——
        # 原实现两处都 addWidget，Qt 后加者胜，主网格 (3,1)/(4,0) 两格
        # 空置、face_row 行号按 9 个控件推导与实际 7 个不符。
        checks = (self.ck_redact_filenames,
                  self.ck_recursive, self.ck_meta, self.ck_com,
                  self.ck_detect_seals, self.cb_material_profile,
                  self.ck_formula_transform)
        for i, c in enumerate(checks):
            grid.addWidget(c, i // 2, i % 2)
        # P0 可读性：假名样式按钮放主网格 (3,1) 空置格——零新增行/列，
        # 守住 r138/r90 零滚动布局（NER 行塞第 4 个按钮会撑宽 59px 触发
        # 水平滚动条）。三页（脱敏/还原/复核）共享同一设置状态。
        self.btn_pseudonym_style = QPushButton("假名样式…")
        self.btn_pseudonym_style.setToolTip(
            "脱敏产物中假名的视觉样式：加粗/颜色/下划线/斜体（当前作用于 "
            "docx）。让脱敏部分一眼可辨，便于人工核对；默认全关，产物与"
            "历史版本逐字节一致。三页（脱敏/还原/复核）共用同一设置。")
        self.btn_pseudonym_style.clicked.connect(self._open_pseudonym_style)
        grid.addWidget(self.btn_pseudonym_style, len(checks) // 2, 1)
        # r125：肖像行放到复选框之后的下一行，行号按控件数推导。此前硬编码
        # 为 4，r121 增加复选框后与末行两个控件同格重叠，这里一并修正。
        face_row = QHBoxLayout()
        face_row.addWidget(QLabel("肖像处理："))
        face_row.addWidget(self.cb_face_mode, 1)
        grid.addLayout(face_row, (len(checks) + 1) // 2, 0, 1, 2)
        outer.addLayout(grid)

        # r447：OCR 相关开关集中一处（总开关→扫描件→文字版），去掉原
        # 「处理 PDF/OFD」开关（PDF/OFD 始终处理）。联动与警告见 _on_ocr_toggled。
        g_ocr = QGroupBox("扫描件与 OCR")
        ocr_box = QVBoxLayout(g_ocr)
        ocr_box.setContentsMargins(8, 4, 8, 4)
        ocr_box.setSpacing(2)
        ocr_row = QHBoxLayout()
        ocr_row.addWidget(self.ck_ocr)
        ocr_row.addWidget(self.ck_process_scans)
        ocr_box.addLayout(ocr_row)
        side_row = QHBoxLayout()
        side_row.addWidget(self.ck_ocr_sidecar)
        side_row.addWidget(self.ck_ocr_sidecar_images)
        ocr_box.addLayout(side_row)
        ocr_box.addWidget(self.lb_embedded_warn)
        outer.addWidget(g_ocr)

        # PDF 子分组：与常规项分离，避免「跳过 PDF」和「PDF 模式」并列
        # 造成误解（都跳过 PDF 了还配 PDF 模式，是矛盾的两个选项）
        # r90：去掉 GroupBox 外框（只留一行内容），省掉标题与边框约 22px
        g_pdf = QWidget()
        f = QFormLayout(g_pdf)
        f.setContentsMargins(0, 0, 0, 0)
        self.cb_pdf_mode = QComboBox()
        self.cb_pdf_mode.addItem("真清洗（删除原文本指令并重绘）", "clean")
        self.cb_pdf_mode.addItem("整页光栅化（最彻底、不可编辑）", "raster")
        self.cb_pdf_mode.addItem("仅覆盖层（保留底层文本）", "overlay")
        # r73：默认自动，按物理内存选 DPI（8GB 机 180/16GB 机 200/32GB+ 机 240）；
        # 用户自填 >0 时视为手动覆盖。
        self.sp_pdf_dpi = QSpinBox()
        self.sp_pdf_dpi.setRange(0, 600)
        self.sp_pdf_dpi.setValue(0)
        self.sp_pdf_dpi.setSpecialValueText("自动（按内存）")
        # r90：模式与 DPI 同一行横排（原先上下两行 → 多占一行高度）
        row_pdf = QHBoxLayout()
        lb_pdf = QLabel("PDF 方式：")
        lb_pdf.setStyleSheet(_QSS_HINT)
        row_pdf.addWidget(lb_pdf)
        row_pdf.addWidget(self.cb_pdf_mode, 1)
        row_pdf.addWidget(QLabel("DPI："))
        row_pdf.addWidget(self.sp_pdf_dpi)
        f.addRow(row_pdf)
        outer.addWidget(g_pdf)
        return g


    def _build_ner_box(self) -> QGroupBox:
        """NER 模式选择（r332 重构为四档）。

        ONNX（许可链条不清晰 + 实测零增益）与 THULAC（商用许可冲突）已移除，
        只剩两级后端：词典（零依赖）与 jieba 分词（MIT，纯本地）。
        auto 按可用提交额度在两者间选择；旧配置里的 fast/full/onnx/thulac
        由 get_ner 自动映射到 jieba，不报错。
        """
        g = QGroupBox("中文 NER（命名实体识别）")
        f = QFormLayout(g)
        self.cb_ner = QComboBox()
        # r138：限制最小内容长度，避免最长档位把右列撑宽触发水平滚动条。
        self.cb_ner.setMinimumContentsLength(18)
        self.cb_ner.addItem("自适应（按本机性能自动选，推荐）", "auto")
        self.cb_ner.addItem("仅内置词典（零依赖，常驻最小）", "dict")
        self.cb_ner.addItem("词典+jieba 分词（MIT，纯本地，识别更稳）", "jieba")
        self.cb_ner.addItem("最高召回（jieba+tagger-35m，最全但较慢）", "max_recall")
        self.cb_ner.addItem("关闭 NER（只跑规则层）", "off")
        # J1017（J-0369）：max_recall 档依赖 onnxruntime+模型，缺依赖时
        # 实际等效「词典+jieba」（J-0318 降级告警只有日志）——档位文字
        # 如实标注，避免用户误以为补召能力生效。探测失败按可用呈现
        # （保守不阻断；运行期 get_ner 仍有降级告警兜底）。
        try:
            from .ner import max_recall_available as _mra
            if not _mra():
                _i = self.cb_ner.findData("max_recall")
                if _i >= 0:
                    self.cb_ner.setItemText(
                        _i, "最高召回（本机缺 tagger 运行时，实际等效「词典+jieba」）")
        except Exception:
            pass
        f.addRow("模式：", self.cb_ner)
        self.ed_officers = QLineEdit()
        # r347：框被两个词库按钮挤窄，长 placeholder 显示不全（截图证实）→
        # 缩短为最短提示，完整用途与分隔规则移到 tooltip（悬浮可读）。
        self.ed_officers.setPlaceholderText("逗号分隔，例：张伟,李明")
        self.ed_officers.setToolTip(
            "填写本案必须脱敏的执法人员姓名，逗号分隔。\n"
            "命中在任意位置强制脱敏，按「执法人员」类型进报告与复核台。\n"
            "仅本批生效、不跨批次持久；不能压过白名单豁免。\n"
            "与「强制脱敏词库」不同：词库跨批持久、优先于白名单、兜底识别器漏掉的词。\n"
            "例：张伟,李 明,库尔班·买买提")
        # r109：白名单由逗号文本框改为「豁免词库…」按钮 + 对话框，
        # 与黑名单（强制脱敏词库）风格统一；词库文件豁免词库.txt。
        self.btn_whitelist = QPushButton("豁免词库…")
        self.btn_whitelist.setToolTip(
            "维护「不脱敏」的词（本地纯文本文件，离线）。\n"
            "命中这些词的候选会被整体放行；强制脱敏词库的命中优先于白名单。")
        self.btn_whitelist.clicked.connect(self._open_whitelist)
        # r90：执法人员与词库按钮同一行（原先上下两行 → 省一行高度）
        # r107：行尾追加「强制脱敏词库」按钮（对话框编辑，不加表单行，
        # 保 r90 零滚动布局不变）。
        row_ner = QHBoxLayout()
        row_ner.addWidget(QLabel("执法人员："))
        row_ner.addWidget(self.ed_officers, 1)
        row_ner.addWidget(self.btn_whitelist)
        self.btn_blacklist = QPushButton("强制脱敏词库…")
        self.btn_blacklist.setToolTip(
            "维护「必须脱敏」的词（本地纯文本文件，跨批次持久）。\n"
            "兜底识别器漏掉的词：项目代号、单位简称等；只补不抢，\n"
            "与已识别区间重叠则跳过；命中优先于白名单豁免。\n"
            "与「执法人员」栏不同：后者仅本批生效、按人名类型进报告。\n"
            "默认只给注释示例，删掉行首 # 才生效。")
        self.btn_blacklist.clicked.connect(self._open_blacklist)
        row_ner.addWidget(self.btn_blacklist)
        # r328 / Z-0043：高级选项入口塞进同一行（零新增常驻行），点开才弹
        # 对话框承载 8 个原本只能改 config.json 的脱敏质量/安全开关。
        self.btn_advanced = QPushButton("高级选项…")
        self.btn_advanced.setToolTip(
            "脱敏质量与安全增强开关，以及复核双阈值。默认与本版本默认值一致，"
            "未调整时产物逐字节不变。")
        self.btn_advanced.clicked.connect(self._open_advanced)
        row_ner.addWidget(self.btn_advanced)
        f.addRow(row_ner)
        # r93：新开关塞进原本「映射表密码」那一行，表单行数不变，
        # r90 的零滚动布局（配置区 376px / 视口 389px）不受影响。
        self.ck_write_mapping = QCheckBox("生成映射表（可还原）")
        self.ck_write_mapping.setToolTip(
            "默认关闭：不落盘映射表，报告也不写「原文 -> 替换值」节选，"
            "产物不可还原，还原页与原文残留审计无凭据。\n"
            "需要内部核对或还原时勾选；映射表与报告均含真实敏感信息，"
            "须本机妥善保管、不得随脱敏稿外发。")
        self.ed_password = QLineEdit()
        self.ed_password.setEchoMode(QLineEdit.Password)
        self.ed_password.setMaximumWidth(160)
        self.ed_password.setEnabled(False)
        # r347：密码框第一屏无说明，用户不知道强度规则 → placeholder + tooltip 双提示。
        # 规则权威源 redact/mapping.py validate_password：≥8 位且同时含字母与数字
        # （不强制大写/特殊符号）。
        self.ed_password.setPlaceholderText("≥8位，含字母和数字")
        self.ed_password.setToolTip(
            "映射表加密密码：至少 8 位，且同时包含字母和数字。\n"
            "不强制大写与特殊符号；密码是还原原文的唯一凭据，请务必记牢。"
            "映射表含真实敏感信息，不得随脱敏稿外发。")
        row_map = QHBoxLayout()
        row_map.addWidget(self.ck_write_mapping)
        row_map.addWidget(QLabel("密码："))
        row_map.addWidget(self.ed_password, 1)
        f.addRow(row_map)
        self.ck_write_mapping.toggled.connect(self.ed_password.setEnabled)
        # r90：本机能力探测结果移到**框底说明区**（原为独立表单行，
        # 长文本会把表单撑高并挤压右侧控件宽度）。
        self.lb_ner_hint = QLabel("")
        self.lb_ner_hint.setWordWrap(True)
        self.lb_ner_hint.setStyleSheet(_QSS_HINT)
        self.lb_ner_hint.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        hint_box = QVBoxLayout()
        hint_box.setContentsMargins(0, 4, 0, 0)
        hint_box.addWidget(self.lb_ner_hint)
        f.addRow(hint_box)
        QTimer.singleShot(0, self._refresh_ner_hint)
        return g


    def _refresh_ner_hint(self) -> None:
        """显示本机能力探测结果与自适应档的选择。"""
        try:
            from .capability import probe_machine
            p = probe_machine()
            combo, reason = p.recommend()
            self.lb_ner_hint.setText(
                "额度 %dMB ｜ CPU %s ｜ 自适应将选「%s」｜ 建议并发 %d"
                % (p.avail_commit_mib, p.cpu.label,
                   "仅词典" if combo == "dict" else "词典+jieba 分词",
                   p.recommend_workers()))
            self.lb_ner_hint.setToolTip(reason)
        except Exception as exc:
            self.lb_ner_hint.setText("（能力探测失败：%s）" % str(exc)[:60])


    def _build_types_box(self) -> QGroupBox:
        """实体类型开关：默认启用项勾选，可选项（日期/金额/权属证书/坐标）不勾。

        复选框按 ENTITY_LABELS 声明顺序排列（默认项在前、可选项在后），
        tooltip 显示类型英文键（配合 CLI --entities 使用）。

        r391：全部实体类型统一进本面板（原 GUI_HIDDEN_TYPES 只配不显示，
        需手改 config.json）。36 项 6 列占 6 行，grid 包进 QScrollArea 限高
        200px：展开态不超小屏视口，行多时区域内滚动，折叠态高度不变。
        """
        from .config import DEFAULT_ENABLED

        g = QGroupBox("实体类型（不勾选即不脱敏该类信息）")
        self.ck_types = {}
        # r90：**只设一次布局**。此前先 setLayout(grid) 后又 QVBoxLayout(g)，
        # Qt 只保留最后一次 → 网格被丢弃、只剩按钮行（截图证实）。
        outer = QVBoxLayout()
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(4)
        inner = QWidget()
        grid = QGridLayout(inner)
        grid.setHorizontalSpacing(10)
        # r138：4 行复选框各让 1px，给展开态多留约 3px 纵向余量。
        grid.setVerticalSpacing(1)
        # r90：6 列（整行宽度下 22 项 = 4 行；半栏 3 列需 8 行会被裁）
        # r107：CUSTOM（强制脱敏词）不进类型开关——它由词库驱动而非识别器，
        # 勾选/取消都不影响词库命中，放这里会误导用户。
        # r391：GUI_HIDDEN_TYPES 其余类型取消隐藏，全部类型统一入口可配置。
        # r488：40 项（+产品名/登记证号/备案号/许可证号）6 列会到 7 行，
        # 撑破配置区零滚动条约束（r329 实测 widget 高超视口 5px）——
        # 改 7 列保持 6 行，行高与布局结构不变。
        cols = 7
        for i, (type_key, label) in enumerate(ENTITY_LABELS.items()):
            if type_key == "CUSTOM":
                continue
            ck = QCheckBox(label)
            ck.setChecked(type_key in DEFAULT_ENABLED)
            ck.setToolTip(type_key)
            self.ck_types[type_key] = ck
            grid.addWidget(ck, i // cols, i % cols)
        scroll = QScrollArea()
        scroll.setWidget(inner)
        scroll.setWidgetResizable(True)
        # 限高保护：6 行 ≈ 145px 自然展开刚显示全；小屏/窄窗时区域内部滚动，
        # 不把配置区整体撑出视口（r138/r329 零滚动条约束）。
        scroll.setMaximumHeight(170)
        outer.addWidget(scroll)
        # 底部一行：全选 / 全不选 / 仅默认（22 个复选框逐个点很费事）
        row = QHBoxLayout()
        row.setContentsMargins(0, 4, 0, 0)
        b_all = QPushButton("全选")
        b_none = QPushButton("全不选")
        b_def = QPushButton("仅默认启用")
        b_all.clicked.connect(lambda: self._set_all_types(True))
        b_none.clicked.connect(lambda: self._set_all_types(False))
        b_def.clicked.connect(self._set_default_types)
        for b in (b_all, b_none, b_def):
            row.addWidget(b)
        row.addStretch(1)
        outer.addLayout(row)

        # r90：默认**折叠**——22 项复选框占 146px，是配置区高度的主要来源，
        # 而 95% 的用户用默认启用集即可。折叠后标题显示「已启用 N/22」，
        # 需要调整时才展开。勾选状态在折叠期间完整保留。
        self.types_body = QWidget()
        self.types_body.setLayout(outer)
        self.types_body.setVisible(False)
        fold_row = QHBoxLayout()
        fold_row.setContentsMargins(0, 0, 0, 0)
        b_fold = QPushButton("展开调整 ▸")
        b_fold.setFlat(True)
        b_fold.setCursor(Qt.PointingHandCursor)
        b_fold.clicked.connect(self._toggle_types_body)
        self._btn_types_fold = b_fold
        self.lb_types_count = QLabel("")
        self.lb_types_count.setStyleSheet(_QSS_HINT)
        fold_row.addWidget(self.lb_types_count)
        fold_row.addStretch(1)
        fold_row.addWidget(b_fold)

        root_layout = QVBoxLayout(g)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(1)
        root_layout.addLayout(fold_row)
        root_layout.addWidget(self.types_body)
        # 复选框状态变化时更新计数
        for ck in self.ck_types.values():
            ck.stateChanged.connect(self._update_types_count)
        self._update_types_count()
        # r536 合并：John 新增按钮后展开态该组box被父布局拉伸（163→210），
        # 配置区总高 757 > 视口 590 触发垂直滚动条。固定上限=折叠态高度，
        # 展开的实体类型由内部 QScrollArea 承载（本就可滚），父布局零增高。
        g.setMaximumHeight(165)
        return g


    def _toggle_types_body(self) -> None:
        """展开/折叠实体类型列表（r90）。"""
        show = not self.types_body.isVisible()
        self.types_body.setVisible(show)
        self._btn_types_fold.setText("收起 ▾" if show else "展开调整 ▸")


    def _update_types_count(self) -> None:
        """更新「已启用 N/22」摘要（r90）+ 刷新配置摘要面板。"""
        from .config import DEFAULT_ENABLED
        n = sum(1 for ck in self.ck_types.values() if ck.isChecked())
        self.lb_types_count.setText("已启用 %d / %d 类（默认 %d 类）"
                                    % (n, len(self.ck_types), len(DEFAULT_ENABLED)))
        self._refresh_config_summary()


    def _set_all_types(self, checked: bool) -> None:
        """批量勾选/取消全部实体类型（r90）。"""
        for ck in self.ck_types.values():
            ck.setChecked(checked)


    def _set_default_types(self) -> None:
        """恢复为「仅默认启用项勾选」（r90）。"""
        from .config import DEFAULT_ENABLED
        for key, ck in self.ck_types.items():
            ck.setChecked(key in DEFAULT_ENABLED)

    # ------------------------------------------------------------ 还原页


    def _build_restore_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(12, 12, 12, 12)
        v.setSpacing(10)

        tip = QLabel("本工具默认不生成映射表；如需还原，请先在「脱敏」页勾选"
                     "「生成映射表（可还原）」并重新处理。\n"
                     "凭「脱敏稿 + 映射表 + 密码」还原出原文（仅假名替换模式可还原）；"
                     "还原产物仅限内部核对，切勿直接外发。")
        tip.setWordWrap(True)
        tip.setStyleSheet(_QSS_HINT)
        v.addWidget(tip)

        g = QGroupBox("还原设置")
        f = QFormLayout(g)

        self.ed_restore_inputs = QLineEdit()
        self.ed_restore_inputs.setPlaceholderText("待还原的文件或文件夹路径，多个用分号隔开")
        b_in = QPushButton("浏览…")
        b_in.clicked.connect(self._pick_restore)
        row_in = QHBoxLayout()
        row_in.addWidget(self.ed_restore_inputs, 1)
        row_in.addWidget(b_in)
        f.addRow("待还原：", row_in)

        self.ed_restore_map = QLineEdit()
        b_map = QPushButton("选择…")
        b_map.clicked.connect(self._pick_map)
        row_map = QHBoxLayout()
        row_map.addWidget(self.ed_restore_map, 1)
        row_map.addWidget(b_map)
        f.addRow("映射表：", row_map)

        self.ed_restore_pwd = QLineEdit()
        self.ed_restore_pwd.setEchoMode(QLineEdit.Password)
        f.addRow("密码：", self.ed_restore_pwd)
        v.addWidget(g)

        row_actions = QHBoxLayout()
        self.btn_restore = QPushButton("开始还原")
        self.btn_restore.setMinimumWidth(120)
        self.btn_restore.clicked.connect(self._restore)
        row_actions.addWidget(self.btn_restore)
        # r336 / Z-0044：AI 回稿回填——把 AI 返回的含假名文本换回原文。
        self.btn_ai_restore = QPushButton("AI 回稿回填…")
        self.btn_ai_restore.setToolTip(
            "粘贴 AI 返回的含假名文本，用产生该批假名的映射表换回原文；纯本地、不联网。")
        self.btn_ai_restore.clicked.connect(self._open_ai_restore_dialog)
        row_actions.addWidget(self.btn_ai_restore)
        # P0 可读性：假名样式按钮（与脱敏页共享同一设置状态）。
        self.btn_pseudonym_style_restore = QPushButton("假名样式…")
        self.btn_pseudonym_style_restore.setToolTip(
            "脱敏产物中假名的视觉样式（加粗/颜色/下划线/斜体），与脱敏页"
            "「假名样式…」共用同一设置。")
        self.btn_pseudonym_style_restore.clicked.connect(
            self._open_pseudonym_style)
        row_actions.addWidget(self.btn_pseudonym_style_restore)
        row_actions.addStretch(1)
        v.addLayout(row_actions)

        self.restore_log = QTextEdit()
        self.restore_log.setReadOnly(True)
        self.restore_log.setFont(QFont("Consolas", 9))
        v.addWidget(self.restore_log, 1)
        return w

    # ------------------------------------------------------------ 审计页


    def _build_audit_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(12, 12, 12, 12)
        v.setSpacing(10)

        tip = QLabel("审计上一次（或某次）脱敏批处理的输出目录：\n"
                     "① 原文敏感串有没有残留在 `*_脱敏` 输出里；\n"
                     "② 假名之外的原文有没有被漏脱（引擎重扫描，已知假名会先-token化-，不误报）。")
        tip.setWordWrap(True)
        tip.setStyleSheet(_QSS_HINT)
        v.addWidget(tip)

        # r152 修复（真实功能 bug，r77 遗留）：g / f 原为局部父容器，构造
        # 函数返回后 Python wrapper 被 GC，shiboken 级联销毁 QFormLayout
        # 管理的全部 widget —— 实测 ed_audit_inputs / password / whitelist
        # 的 C++ 对象均 isValid()==False，审计页输入框与「浏览…」按钮在
        # 真实 GUI 里不可用。提升为实例属性保住引用即可，布局结构不变。
        self._audit_group = QGroupBox("审计设置")
        self._audit_form = QFormLayout(self._audit_group)
        f = self._audit_form

        # r152 修复：row_aud 原为局部 QHBoxLayout，函数返回后 Python 引用消失
        # 被 GC，Qt 级联销毁其管理的 ed_audit_inputs（C++ 对象失效），导致
        # 「浏览…」与审计输入框在离屏/真实运行中都不可用。把 layout 与按钮
        # 提升为实例属性保住引用，这是「父 QFormLayout 未正确接管所有权」的
        # 最小修复，不改布局结构（审计页不属于 r138 的 _cfg_scroll）。
        self.ed_audit_inputs = QLineEdit()
        self.ed_audit_inputs.setPlaceholderText("脱敏输出所在的根目录（含 *_脱敏 文件 + 脱敏映射表.map）")
        self._btn_audit_pick = QPushButton("浏览…")
        self._btn_audit_pick.clicked.connect(self._pick_audit_dir)
        self._audit_row = QHBoxLayout()
        self._audit_row.addWidget(self.ed_audit_inputs, 1)
        self._audit_row.addWidget(self._btn_audit_pick)
        f.addRow("输出目录：", self._audit_row)

        self.ed_audit_password = QLineEdit()
        self.ed_audit_password.setEchoMode(QLineEdit.Password)
        f.addRow("映射表密码：", self.ed_audit_password)

        self.ed_audit_whitelist = QLineEdit()
        self.ed_audit_whitelist.setPlaceholderText("例：县人民法院（额外白名单词）")
        f.addRow("额外白名单：", self.ed_audit_whitelist)

        self.btn_audit = QPushButton("开始审计")
        self.btn_audit.setMinimumWidth(120)
        self.btn_audit.clicked.connect(self._audit)
        # J-0273：文档级泄漏门禁（业务逻辑在 audit_gate，GUI 只接线）。
        self.btn_audit_gate = QPushButton("生成门禁判定")
        self.btn_audit_gate.setToolTip(
            "按文档级口径判定上一次审计结果：任一份文档有残留或不可判定即不合格，\n"
            "PDF 产物还须逐份完成渲染页复核确认后才算发布通过。需先点「开始审计」。")
        self.btn_audit_gate.clicked.connect(self._audit_gate_build)
        self.btn_audit_ack = QPushButton("渲染复核确认…")
        self.btn_audit_ack.setToolTip(
            "对 PDF 产物逐份确认已完成人工渲染页复核（红章/图片/签名等渲染层\n"
            "残留无法被文本抽取发现，须人工查看渲染页）。")
        self.btn_audit_ack.clicked.connect(self._audit_gate_acknowledge)
        # J-0285：审计证明文件导出（指纹+分类计数+门禁结论，零明文）。
        self.btn_audit_export = QPushButton("导出证明文件…")
        self.btn_audit_export.setToolTip(
            "把上一次审计结果导出为可交付的 JSON 证明文件：逐文件 SHA256 指纹、\n"
            "分类计数与文档级门禁结论。零明文（路径只出指纹），可用「生成完整性\n"
            "清单」复算核对。须先点「开始审计」。")
        self.btn_audit_export.clicked.connect(self._audit_export_proof)
        # J-0291：审计报告对比（整改前后有效性证据，GB/T 46903 整改台账）。
        self.btn_audit_diff = QPushButton("对比上次报告")
        self.btn_audit_diff.setToolTip(
            "把本次审计结果与会话内上一次审计对比：泄漏新增/解决/持续计数与\n"
            "各项计数变化，用于整改复测闭环。零明文（路径只出指纹、命中词\n"
            "不出现）。须在本会话内审计过两次。")
        self.btn_audit_diff.clicked.connect(self._audit_diff_last)
        row_gate = QHBoxLayout()
        row_gate.addWidget(self.btn_audit)
        row_gate.addStretch(1)
        row_gate.addWidget(self.btn_audit_gate)
        row_gate.addWidget(self.btn_audit_ack)
        row_gate.addWidget(self.btn_audit_export)
        row_gate.addWidget(self.btn_audit_diff)
        v.addLayout(row_gate)
        self._last_audit_report = None
        self._release_gate = None
        self._prev_audit_report = None

        # r152：离线完整性清单入口。放在「审计」标签页内部（该页不属于
        # r138 测量的 _cfg_scroll 配置区，也不新增标签页），复用上面的
        # 输出目录输入框与下面的日志区，仅新增 2 个按钮 + 1 个 GroupBox，
        # 不触碰零滚动条布局。默认不点击即零行为、零联网、零原文落盘。
        self._integrity_group = QGroupBox(
            "离线完整性清单（r151 · 独立工具，不影响脱敏链路）")
        self._integrity_layout = QVBoxLayout(self._integrity_group)
        self._integrity_layout.setSpacing(6)
        self._integrity_tip = QLabel(
            "对上方「输出目录」生成 SHA256 哈希链清单 / 复算校验产物是否被改动。"
            "清单与报告可复算、零原文；不是电子签章或可信时间戳。")
        self._integrity_layout.addWidget(self._integrity_tip)
        self._integrity_row = QHBoxLayout()
        self.btn_integrity_create = QPushButton("生成完整性清单")
        self.btn_integrity_create.clicked.connect(self._integrity_create)
        self.btn_integrity_verify = QPushButton("校验完整性清单")
        self.btn_integrity_verify.clicked.connect(self._integrity_verify)
        self._integrity_row.addWidget(self.btn_integrity_create)
        self._integrity_row.addWidget(self.btn_integrity_verify)
        self._integrity_row.addStretch(1)
        self._integrity_layout.addLayout(self._integrity_row)
        v.addWidget(self._integrity_group)

        self.audit_log = QTextEdit()
        self.audit_log.setReadOnly(True)
        self.audit_log.setFont(QFont("Consolas", 9))
        v.addWidget(self.audit_log, 1)
        return w


    def _build_review_tab(self) -> QWidget:
        """交互式人工复核工作台（r102）。

        仅当「脱敏」页勾选「生成映射表」并跑出 .map 后可载入条目复核；
        默认不生成映射表时此处无数据可载，与 r93「默认不可还原」口径一致。
        复核稿从【源文件】重跑生成，仅被改动的条目使用新值，其余与正常脱敏一致。
        """
        # r177：用 QScrollArea 包裹整个内容。复核页控件较多（设置 / 表格 /
        # 批量 / 进度 / 补录 / 日志 / 进度条），窗口较矮时底部会被截断且无滚动；
        # 包裹后内容超高可滚动，与「脱敏」页（r90 已用 QScrollArea）保持一致。
        # r616：去掉整页 QScrollArea（精简模式零滚动条）；低频区块收进弹窗。
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(10, 6, 10, 6)
        v.setSpacing(6)

        tip = QLabel(
            "复核台依赖落盘映射表：仅当「脱敏」页勾选「生成映射表」并跑出 .map 后，"
            "这里才能载入条目复核。默认不生成映射表时无数据可载。\n"
            "复核稿从【源文件】重跑生成，仅改动条目用新值；复核记录/产物须本机保管、"
            "不得随脱敏稿外发。批量/撤销/进度/补录见「复核工具…」。")
        tip.setWordWrap(True)
        tip.setStyleSheet(_QSS_HINT)
        v.addWidget(tip)

        g = QGroupBox("复核设置")
        f = QFormLayout(g)
        self.ed_review_map = QLineEdit()
        self.ed_review_map.setPlaceholderText("选择脱敏输出的 脱敏映射表.map")
        b_map = QPushButton("选择…")
        b_map.clicked.connect(self._pick_review_map)
        row_map = QHBoxLayout()
        row_map.addWidget(self.ed_review_map, 1)
        row_map.addWidget(b_map)
        f.addRow("映射表：", row_map)

        self.ed_review_pwd = QLineEdit()
        self.ed_review_pwd.setEchoMode(QLineEdit.Password)
        f.addRow("映射表密码：", self.ed_review_pwd)

        self.ed_review_source = QLineEdit()
        self.ed_review_source.setPlaceholderText("原始待脱敏源（文件夹或文件），用于重跑生成复核稿")
        b_src = QPushButton("浏览文件夹…")
        b_src.clicked.connect(self._pick_review_source_dir)
        b_src_file = QPushButton("浏览文件…")
        b_src_file.clicked.connect(self._pick_review_source_file)
        row_src = QHBoxLayout()
        row_src.addWidget(self.ed_review_source, 1)
        row_src.addWidget(b_src)
        row_src.addWidget(b_src_file)
        f.addRow("源文件：", row_src)
        # P0 可读性：假名样式按钮（与脱敏/还原页共享同一设置状态）。
        row_style = QHBoxLayout()
        self.btn_pseudonym_style_review = QPushButton("假名样式…")
        self.btn_pseudonym_style_review.setToolTip(
            "脱敏产物中假名的视觉样式（加粗/颜色/下划线/斜体），与脱敏页"
            "「假名样式…」共用同一设置；复核稿重跑时同样生效。")
        self.btn_pseudonym_style_review.clicked.connect(
            self._open_pseudonym_style)
        row_style.addWidget(self.btn_pseudonym_style_review)
        row_style.addStretch(1)
        f.addRow("假名样式：", row_style)
        v.addWidget(g)

        hb = QHBoxLayout()
        self.btn_review_load = QPushButton("载入映射表")
        self.btn_review_load.clicked.connect(self._review_load)
        self.btn_review_all_keep = QPushButton("全部设为保留")
        self.btn_review_all_keep.clicked.connect(self._review_all_keep)
        # J-0258：风险排序 + 低风险自动批准（业务逻辑在 review_risk，GUI 只接线）。
        self.btn_review_risk_sort = QPushButton("按风险排序")
        self.btn_review_risk_sort.setToolTip(
            "按风险分降序重排复核列表：证件/人名等直接标识符与长文本优先，\n"
            "同分保持原序；AI 建议列与撤销栈同步重排，排序不改变任何决策。")
        self.btn_review_risk_sort.clicked.connect(self._review_sort_by_risk)
        self.btn_review_auto_approve = QPushButton("自动批准低风险")
        self.btn_review_auto_approve.setToolTip(
            "标出低风险保留项（如短日期/金额）无需逐条确认，并选中第一条\n"
            "需人工复核的行；证件/人名等直接标识符与回填/改名决策永不自动批准。")
        self.btn_review_auto_approve.clicked.connect(self._review_auto_approve)
        self.btn_review_record = QPushButton("导出复核记录")
        self.btn_review_record.clicked.connect(self._review_export_record)
        self.btn_review_export = QPushButton("导出复核稿")
        self.btn_review_export.clicked.connect(self._review_export)
        hb.addWidget(self.btn_review_load)
        hb.addWidget(self.btn_review_all_keep)
        hb.addWidget(self.btn_review_risk_sort)
        hb.addWidget(self.btn_review_auto_approve)
        hb.addStretch(1)
        hb.addWidget(self.btn_review_record)
        hb.addWidget(self.btn_review_export)
        v.addLayout(hb)

        # r149 路线 C：AI 辅助复核（本地模型，离线）。默认关、绝不自动套用决策。
        self._review_box_ai = QGroupBox("AI 辅助复核（路线 C，本地模型，离线）")
        ga = self._review_box_ai
        fa = QFormLayout(ga)
        row_ai = QHBoxLayout()
        self.cb_review_ai = QCheckBox("启用 AI 辅助建议")
        self.cb_review_ai.setToolTip(
            "勾选后点击「生成 AI 建议」：基于本地规则 + 可选 jieba 分词，\n"
            "对每条复核项给出提示/建议（如审判人员姓名通常应保留）。\n"
            "AI 仅标记，绝不自动套用决策；是否采纳由你在表格里点「采纳选中行建议」。")
        self.cb_review_ai_thulac = QCheckBox("分词精检(jieba)")
        self.cb_review_ai_thulac.setToolTip(
            "启用 jieba 分词做二次提示（如人名里混入地名/机构片段）。\n"
            "首次会加载本地模型，稍慢；不勾则仅用纯规则。")
        self.btn_review_ai_gen = QPushButton("生成 AI 建议")
        self.btn_review_ai_gen.clicked.connect(self._review_ai_gen)
        self.btn_review_ai_apply = QPushButton("采纳选中行建议")
        self.btn_review_ai_apply.clicked.connect(self._review_ai_apply)
        self.btn_review_ai_apply.setEnabled(False)
        row_ai.addWidget(self.cb_review_ai)
        row_ai.addWidget(self.cb_review_ai_thulac)
        row_ai.addWidget(self.btn_review_ai_gen)
        row_ai.addWidget(self.btn_review_ai_apply)
        row_ai.addStretch(1)
        fa.addRow(row_ai)

        # r149 路线 C：第 6 列「AI 建议」（默认关，绝不自动套用决策）。
        self.review_table = QTableWidget(0, 6)
        self.review_table.setHorizontalHeaderLabels(
            ["类型", "原文（归一化）", "默认假名", "决策", "自定义值", "AI 建议"])
        self.review_table.horizontalHeader().setStretchLastSection(True)
        self.review_table.setColumnWidth(0, 90)
        self.review_table.setColumnWidth(1, 200)
        self.review_table.setColumnWidth(2, 160)
        self.review_table.setColumnWidth(3, 120)
        self.review_table.setColumnWidth(4, 160)
        # r131：支持多行选中，供「批量同代号」使用（按行选，不含表头）。
        self.review_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.review_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        # J-0290：键盘优先 triage——表格聚焦时 A=保留假名 R=回填原文 Z=预览。
        # eventFilter 只在 review_table 有焦点时拦截按键，输入框打字不受影响。
        self.review_table.installEventFilter(self)
        self.review_table.setToolTip(
            "键盘操作（表格聚焦时）：A=保留假名（通过）· R=回填原文 · Z=预览详情；\n"
            "裁决后自动跳到下一行。方向键/Home/End 照常导航。")
        v.addWidget(self.review_table, 1)

        # r131：批量同代号 + 撤销栈（纯内存，不落盘）。
        self._review_box_batch = QGroupBox("批量与撤销（r131）")
        gb = self._review_box_batch
        fb = QFormLayout(gb)
        row_batch = QHBoxLayout()
        self.ed_batch_alias = QLineEdit()
        self.ed_batch_alias.setPlaceholderText("选中多行后填写统一代号，如「某某甲」")
        self.btn_review_batch = QPushButton("批量设为同一代号")
        self.btn_review_batch.clicked.connect(self._review_batch_apply)
        row_batch.addWidget(self.ed_batch_alias, 1)
        row_batch.addWidget(self.btn_review_batch)
        fb.addRow("批量代号：", row_batch)
        row_undo = QHBoxLayout()
        self.btn_review_undo = QPushButton("撤销")
        self.btn_review_redo = QPushButton("重做")
        self.btn_review_undo.clicked.connect(self._review_undo)
        self.btn_review_redo.clicked.connect(self._review_redo)
        row_undo.addWidget(self.btn_review_undo)
        row_undo.addWidget(self.btn_review_redo)
        row_undo.addStretch(1)
        fb.addRow("决策历史：", row_undo)

        # r131：复核进度显式开关。默认关时按钮禁用、不写盘、不读盘。
        self._review_box_progress = QGroupBox("复核进度（r131）")
        gp = self._review_box_progress
        fp = QFormLayout(gp)
        self.cb_review_progress = QCheckBox(
            "允许保存 / 恢复复核进度（只记录决策，绝不含原文）")
        self.cb_review_progress.setChecked(False)
        self.cb_review_progress.toggled.connect(self._review_progress_toggled)
        fp.addRow(self.cb_review_progress)
        row_prog = QHBoxLayout()
        self.btn_review_progress_save = QPushButton("保存进度")
        self.btn_review_progress_restore = QPushButton("恢复进度")
        self.btn_review_progress_save.clicked.connect(self._review_progress_save)
        self.btn_review_progress_restore.clicked.connect(self._review_progress_restore)
        self.btn_review_progress_save.setEnabled(False)
        self.btn_review_progress_restore.setEnabled(False)
        row_prog.addWidget(self.btn_review_progress_save)
        row_prog.addWidget(self.btn_review_progress_restore)
        row_prog.addStretch(1)
        fp.addRow(row_prog)

        # r104：人工补录漏项——复核人指出识别器漏掉的实体，
        # 重跑时引擎对漏检的出现位置主动补缺（填补缝隙，不碰已脱敏区间）。
        self._review_box_manual = QGroupBox("人工补录漏项（r104）")
        gm = self._review_box_manual
        fm = QFormLayout(gm)
        self.cb_manual_type = QComboBox()
        for t, lab in ENTITY_LABELS.items():
            self.cb_manual_type.addItem(lab, t)
        self.ed_manual_text = QLineEdit()
        self.ed_manual_text.setPlaceholderText("源文件中真实存在的文本（如漏识别的人名 / 地址片段）")
        self.ed_manual_pseudo = QLineEdit()
        self.ed_manual_pseudo.setPlaceholderText("留空 = 按类型自动生成假名；填写 = 自定义替换值")
        fm.addRow("实体类型：", self.cb_manual_type)
        fm.addRow("原文：", self.ed_manual_text)
        fm.addRow("替换值：", self.ed_manual_pseudo)
        hm = QHBoxLayout()
        self.btn_manual_add = QPushButton("添加补录")
        self.btn_manual_add.clicked.connect(self._review_manual_add)
        self.btn_manual_del = QPushButton("删除选中")
        self.btn_manual_del.clicked.connect(self._review_manual_del)
        hm.addWidget(self.btn_manual_add)
        hm.addWidget(self.btn_manual_del)
        hm.addStretch(1)
        fm.addRow(hm)
        self.manual_list = QListWidget()
        self.manual_list.setMaximumHeight(96)
        fm.addRow(self.manual_list)

        # Z-0232：待确认组（低置信灰区）。hold 模式下灰区命中未自动替换，
        # 此处逐条采纳（转 r104 补录管道，重跑替换）或放弃（保持原文）；
        # flag 模式下已替换，条目带「已替换」前缀提示走表格「授权回填」。
        self._review_box_pending = QGroupBox("待确认组（低置信灰区，Z-0232）")
        gp = self._review_box_pending
        vp = QVBoxLayout(gp)
        self.pending_list = QListWidget()
        self.pending_list.setMaximumHeight(120)
        vp.addWidget(self.pending_list)
        hp = QHBoxLayout()
        self.btn_pending_accept = QPushButton("采纳选中（重跑时替换）")
        self.btn_pending_accept.clicked.connect(self._review_pending_accept)
        self.btn_pending_dismiss = QPushButton("放弃选中")
        self.btn_pending_dismiss.clicked.connect(self._review_pending_dismiss)
        hp.addWidget(self.btn_pending_accept)
        hp.addWidget(self.btn_pending_dismiss)
        hp.addStretch(1)
        vp.addLayout(hp)

        self.review_log = QTextEdit()
        self.review_log.setReadOnly(True)
        self.review_log.setFont(QFont("Consolas", 9))
        self.review_log.setMaximumHeight(88)
        v.addWidget(self.review_log)

        self.review_progress = QProgressBar()
        self.review_progress.setTextVisible(True)
        self.review_progress.setFormat("%p%")
        v.addWidget(self.review_progress)

        self.review_pairs: list = []      # 当前载入的原始 ReviewPair 列表
        self.review_rows: list = []       # 每行控件：(combo, custom_edit)
        self.review_manuals: list = []    # r104：人工补录条目 ManualEntry 列表
        self.review_history = None        # r131：撤销栈，载入映射表时初始化
        self._review_guard = False        # r131：程序化改控件时抑制信号重复入栈
        self._review_root = w
        self._review_layout = v
        # r616：低频区块默认进「复核工具」弹窗；完整模式由 _apply_review_mode 归位。
        self._review_tool_dlg = QDialog(self)
        self._review_tool_dlg.setWindowTitle("复核工具（AI 建议 / 批量撤销 / 进度 / 补录）")
        self._review_tool_dlg.resize(760, 620)
        tool_outer = QVBoxLayout(self._review_tool_dlg)
        tool_outer.setContentsMargins(10, 10, 10, 10)
        tool_sa = QScrollArea()
        tool_sa.setWidgetResizable(True)
        tool_sa.setFrameShape(QFrame.NoFrame)
        tool_host = QWidget()
        tool_lay = QVBoxLayout(tool_host)
        tool_lay.setContentsMargins(0, 0, 0, 0)
        tool_lay.setSpacing(8)
        tool_sa.setWidget(tool_host)
        tool_outer.addWidget(tool_sa)
        tool_row = QHBoxLayout()
        tool_close = QPushButton("完成")
        tool_close.clicked.connect(self._review_tool_dlg.accept)
        tool_row.addStretch(1)
        tool_row.addWidget(tool_close)
        tool_outer.addLayout(tool_row)
        self._review_tool_host = tool_host
        self._review_tool_layout = tool_lay
        # 「复核工具…」入口按钮放在按钮行（hb）末尾，任何模式都可打开。
        self._btn_review_tool = QPushButton("复核工具…")
        self._btn_review_tool.clicked.connect(self._open_review_tools)
        hb.addWidget(self._btn_review_tool)
        self._reparent_review_boxes(True)
        return w


    def _build_about_tab(self) -> QWidget:
        """关于：作者 / 版权声明 / README / 更新记录，全部本地离线内容。

        文档由 redact.about 提供：源码模式读工程根文件，目录版 / exe
        回退到打包时内嵌进 about.py 的副本（_pack_patch.py 自动刷新）。
        """
        from . import about as _about

        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(14, 12, 14, 12)

        head = QLabel(_about.summary_text(_PKG_VERSION))
        head.setStyleSheet("font-size:13px;")
        head.setWordWrap(True)
        root.addWidget(head)

        root.addSpacing(6)

        tabs = QTabWidget()
        tabs.addTab(self._doc_browser(_about.readme_text()), "说明（README）")
        tabs.addTab(self._doc_browser(_about.whatsnew_text()), "更新记录")
        root.addWidget(tabs, 1)
        return w


    @staticmethod
    def _doc_browser(text: str) -> QTextBrowser:
        """只读文档视图：按 Markdown 渲染（表格 / 列表 / 代码块），纯文本兜底。"""
        tb = QTextBrowser()
        tb.setOpenExternalLinks(True)
        try:
            tb.setMarkdown(text)
        except Exception:
            tb.setPlainText(text)
        # setMarkdown 对空内容不报错但无意义，统一兜底为纯文本
        if not tb.toPlainText().strip():
            tb.setPlainText(text)
        return tb

    # ------------------------------------------------------------ 槽函数
