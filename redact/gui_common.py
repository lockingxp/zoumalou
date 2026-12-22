"""GUI 共享模块级组件——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

DropListWidget/_PageCanvas/SelectionMarkDialog/Worker/QSS 常量/资源路径，
供 gui.py 主文件与各 gui_* Mixin 共用；gui.py 通过 star 兼容 import 保持
`redact.gui.DropListWidget` 等旧引用路径不变。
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



# ---------------------------------------------------------------- 拖放列表


# r329 现代化主题（r334 应用户要求删除深色主题，固定单一浅色 WorkBuddy 风格）。
# 白底 + 蓝灰点缀；全局 QSS 只改「颜色 / 圆角 / 控件态 / 字体」，不改尺寸类属性
#（padding / margin / min-height / min-width），以免撑破 r138 的零滚动布局。
# 显式覆盖 QScrollArea 内容 widget 背景，杜绝白块残留。
# 拖放列表的专属态仍在 DropListWidget 自身 setStyleSheet，此处定义基础态。
# r346：QToolTip 原 background/color 同为 #1f2329（深色模式残留→黑底黑字不可读），
# 改浅底深字；并给固定宽度区间（240~360px）让长提示折行，避免单行横条铺满界面
# （截图证实）。QToolTip 是独立 top-level 窗口，宽度不影响主界面零滚动布局。

# r436（r408 红线 P2）：19 处重复的小提示内联样式抽常量——同一样式串散落
# 各页面控件，改色须逐处替换；统一从这里取。
_QSS_HINT = "color:#8b98ab;font-size:11px;"    # 次要说明文字
_QSS_OK = "color:#5fd49a;font-size:11px;"      # 成功状态
_QSS_WARN = "color:#f0b45b;font-size:11px;"    # 警示状态

_APP_QSS = """
QWidget{font-family:"Segoe UI","Microsoft YaHei",sans-serif;font-size:12px;color:#1f2329;}
QMainWindow,QDialog{background:#f7f8fa;}
QScrollArea{background:#f7f8fa;border:0;}
QScrollArea > QWidget > QWidget{background:#f7f8fa;}
QTabWidget::pane{border:1px solid #dee0e3;border-radius:8px;background:#ffffff;}
QTabBar::tab{padding:8px 18px;color:#646a73;background:transparent;border:1px solid transparent;
  border-bottom:2px solid transparent;margin:0 2px;}
QTabBar::tab:selected{color:#3370ff;border-bottom:2px solid #3370ff;font-weight:600;}
QTabBar::tab:hover:!selected{color:#1f2329;background:#f2f3f5;}
QGroupBox{border:1px solid #dee0e3;border-radius:8px;background:#ffffff;margin-top:10px;
  font-weight:600;color:#1f2329;}
QGroupBox::title{subcontrol-origin:margin;subcontrol-position:top left;left:12px;padding:0 4px;
  color:#3370ff;}
QPushButton{background:#ffffff;color:#1f2329;border:1px solid #c9cdd4;border-radius:6px;
  padding:5px 14px;}
QPushButton:hover{background:#f2f3f5;border-color:#3370ff;}
QPushButton:pressed{background:#e8efff;}
QPushButton:disabled{color:#a8abb2;background:#f7f8fa;border-color:#dee0e3;}
QLineEdit,QPlainTextEdit,QTextEdit,QSpinBox,QDoubleSpinBox{background:#ffffff;
  border:1px solid #c9cdd4;border-radius:6px;padding:3px 7px;selection-background-color:#e8efff;}
QLineEdit:focus,QPlainTextEdit:focus,QTextEdit:focus,QSpinBox:focus,QDoubleSpinBox:focus{
  border-color:#3370ff;}
QComboBox{background:#ffffff;border:1px solid #c9cdd4;border-radius:6px;padding:3px 8px;}
QComboBox:hover{border-color:#3370ff;}
QComboBox QAbstractItemView{background:#ffffff;border:1px solid #c9cdd4;
  selection-background-color:#e8efff;}
QCheckBox::indicator{width:15px;height:15px;border-radius:4px;
  border:1px solid #c9cdd4;background:#ffffff;}
QCheckBox::indicator:checked{background:#ffffff;border-color:#c9cdd4;
  image:url(__CHECK_ICON__);}                 /* 开关：黑色对勾 */
QRadioButton::indicator{width:15px;height:15px;border-radius:8px;
  border:1px solid #c9cdd4;background:#ffffff;}
QRadioButton::indicator:checked{background:#ffffff;border-color:#c9cdd4;
  image:url(__RADIO_ICON__);}                 /* 多选一：黑色实心圆点 */
QCheckBox::indicator:hover,QRadioButton::indicator:hover{border-color:#8b98ab;}
QProgressBar{border:0;border-radius:6px;background:#dee0e3;height:8px;text-align:center;}
QProgressBar::chunk{border-radius:6px;background:#3370ff;}
QScrollBar:vertical{width:10px;background:transparent;}
QScrollBar::handle:vertical{background:#c9cdd4;border-radius:5px;}
QScrollBar::handle:vertical:hover{background:#3370ff;}
QScrollBar:horizontal{height:10px;background:transparent;}
QScrollBar::handle:horizontal{background:#c9cdd4;border-radius:5px;}
QToolTip{background:#ffffff;color:#1f2329;border:1px solid #c9cdd4;border-radius:4px;padding:6px 10px;
  min-width:240px;max-width:360px;}
QSplitter::handle{background:#dee0e3;}
QListWidget{background:#ffffff;border:1px solid #dee0e3;border-radius:6px;}
QListWidget::item{padding:3px 6px;}
QListWidget::item:selected{background:#e8efff;color:#1f2329;}
details,summary{color:#646a73;}
"""

_STYLE_IDLE = (
    "DropListWidget{border:2px dashed #c9cdd4;border-radius:8px;"
    "background:#fafbfc;}"
    "DropListWidget::item{padding:3px 6px;}"
)
_STYLE_HOT = (
    "DropListWidget{border:2px solid #3370ff;border-radius:8px;"
    "background:#e8efff;}"
    "DropListWidget::item{padding:3px 6px;}"
)


def _asset_path(name: str) -> Optional[str]:
    """返回随包 assets 文件的绝对路径（源码态/PyInstaller 解包态通用）。"""
    try:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "assets", name)
        return p if os.path.isfile(p) else None
    except Exception:
        return None


def _resolved_qss() -> str:
    """把 QSS 里的图标占位符替换为随包图标绝对路径（r338）。

    Qt 样式表 `image:url()` 相对路径在打包/多工作目录下不稳定，故填绝对路径；
    `__file__` 在源码态与 PyInstaller 解包态都指向 app/redact/gui.py，assets 同目录。
    对勾 / 圆点分别用于复选框（开关）/ 单选框（多选一）；图标缺失时退化为
    空心框，绝不因可选装饰导致界面起不来。
    """
    out = _APP_QSS
    for ph, name in (("__CHECK_ICON__", "check_black.png"),
                     ("__RADIO_ICON__", "radio_black.png")):
        icon = _asset_path(name)
        if icon:
            out = out.replace(ph, icon.replace("\\", "/"))
        else:
            out = out.replace("image:url(%s);" % ph, "")
    return out


class DropListWidget(QListWidget):
    """文件队列本身即拖放区（拖放区与列表合并）。

    空列表时在视口正中绘制拖入提示；队列非空时仍接受拖放以继续追加。
    只有以 URL（文件/文件夹）形式进来的拖放被拦截；其它类型交给
    QListWidget 默认行为，不破坏内部交互。
    """

    pathsDropped = Signal(list)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setMinimumHeight(160)
        self.setStyleSheet(_STYLE_IDLE)
        # r90：原提示 5 行且含长路径说明，窄栏下会溢出虚线框（截图证实）。
        # 压缩为 4 行短句，完整说明移到 tooltip。
        self._hint = (
            "把文件或文件夹拖到这里\n"
            "拖文件夹自动递归，拖单文件直接处理\n"
            "（也可用下方按钮选择）"
        )
        self.setToolTip(
            "拖入文件夹：自动递归子目录，输出建在源文件夹【同级】"
            "「源文件夹名_脱敏」（内部每个目录与文件都加 `_脱敏` 后缀）。\n"
            "拖入单文件：输出保存在源文件同目录「源文件名_脱敏」。\n"
            "右侧「处理选项」里可分别关闭图片 / PDF / OFD 的处理。")

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if self.count() == 0:
            painter = QPainter(self.viewport())
            painter.setPen(QColor("#8b98ab"))
            font = QFont()
            font.setPointSize(10)
            painter.setFont(font)
            # r90：原用 Qt.AlignCenter 绘制多行文本**不换行**——行宽超出
            # 控件宽度时直接被裁掉（截图证实提示文字溢出虚线框）。
            # 加 Qt.TextWordWrap 让长句按控件宽度自动折行。
            painter.drawText(self.viewport().rect(),
                             Qt.AlignCenter | Qt.TextWordWrap, self._hint)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setStyleSheet(_STYLE_HOT)
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dragLeaveEvent(self, event) -> None:
        self.setStyleSheet(_STYLE_IDLE)
        super().dragLeaveEvent(event)

    def dropEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            paths = [u.toLocalFile() for u in event.mimeData().urls()
                     if u.toLocalFile()]
            if paths:
                self.pathsDropped.emit(paths)
            event.acceptProposedAction()
            # r177：直接复位高亮样式，切勿再调 self.dragLeaveEvent(event)——
            # 该方法的形参类型是 QDragLeaveEvent，而 dropEvent 拿到的是
            # QDropEvent，误传会触发 TypeError（见诊断错误.log 实录）。
            self.setStyleSheet(_STYLE_IDLE)
        else:
            super().dropEvent(event)


# ---------------------------------------------------------------- 工作线程


def _dialog_button_row(save_text: str = "保存并关闭",
                       cancel_text: str = "取消"
                       ) -> tuple[QHBoxLayout, QPushButton, QPushButton]:
    """对话框底部按钮行：右对齐 stretch + 主按钮 + 取消（r479 抽取自三处重复）。

    只负责摆位与构造，信号连接与业务留在各对话框（View 层零业务下沉）。
    """
    bb = QHBoxLayout()
    save = QPushButton(save_text)
    cancel = QPushButton(cancel_text)
    bb.addStretch(1)
    bb.addWidget(save)
    bb.addWidget(cancel)
    return bb, save, cancel


class Worker(QThread):
    logLine = Signal(str)
    progress = Signal(int, int, str)
    pageProgress = Signal(int, int, str)
    finishedWith = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable, parent=None):
        super().__init__(parent)
        self._fn = fn
        # r436（r408 红线 P2）：裸 bool 跨线程读写欠规范（GIL 下实际安全），
        # 改 threading.Event——与主窗口 _pause_flag 同一原语。
        self._cancel_evt = threading.Event()

    def cancel(self) -> None:
        self._cancel_evt.set()

    def run(self) -> None:
        try:
            report = self._fn(
                log=lambda m: self.logLine.emit(str(m)),
                progress=lambda d, t, n: self.progress.emit(d, t, n),
                page_progress=lambda d, t, n: self.pageProgress.emit(d, t, n),
                cancel=lambda: self._cancel_evt.is_set(),
            )
            self.finishedWith.emit(report)
        except Exception:
            self.failed.emit(traceback.format_exc())


# ---------------------------------------------------------------- 主窗口


class _PageCanvas(QLabel):
    """r353：划词补标的页面画布——支持鼠标拖选矩形（橡皮筋）。"""

    def __init__(self, scale: float, on_select, parent=None):
        super().__init__(parent)
        self._scale = scale
        self._on_select = on_select      # 回调：拖选结束（widget 矩形）
        self._origin: Optional[QPoint] = None
        self._rubber: Optional[QRubberBand] = None
        self.setMouseTracking(False)
        self.setAlignment(Qt.AlignLeft | Qt.AlignTop)

    def mousePressEvent(self, ev) -> None:
        if ev.button() == Qt.LeftButton:
            self._origin = ev.position().toPoint()
            if self._rubber is None:
                self._rubber = QRubberBand(QRubberBand.Rectangle, self)
            self._rubber.setGeometry(QRect(self._origin, QRect()))
            self._rubber.show()
        super().mousePressEvent(ev)

    def mouseMoveEvent(self, ev) -> None:
        if self._rubber is not None and self._origin is not None:
            self._rubber.setGeometry(
                QRect(self._origin, ev.position().toPoint()).normalized())
        super().mouseMoveEvent(ev)

    def mouseReleaseEvent(self, ev) -> None:
        if self._rubber is not None and self._origin is not None:
            r = QRect(self._origin, ev.position().toPoint()).normalized()
            self._rubber.hide()
            self._origin = None
            # 有效拖选：面积过小（<6x6）视为误触，忽略。
            if r.width() >= 6 and r.height() >= 6:
                self._on_select(r)
        super().mouseReleaseEvent(ev)


class SelectionMarkDialog(QDialog):
    """r353（Z-0045）：版式划词补标对话框。

    PDF 渲染成图（pypdfium2，离线），用户在版式上拖选矩形，按字符坐标反查
    抽出文本，一键并入强制脱敏词库（黑名单）。与现有黑名单对话框同一落盘
    文件与口径（prepare 清洗、去重保序）；扫描件无文字层时明确提示。

    注意：本对话框内所有控件均持实例属性——局部变量作父容器会被 GC 级联
    销毁子 widget（项目实证坑）。
    """

    def __init__(self, parent=None, default_dir: str = ""):
        super().__init__(parent)
        self.setWindowTitle("划词补标（PDF）— 拖选取词进强制脱敏词库")
        self.setMinimumWidth(760)
        self.setMinimumHeight(560)
        self._pdf_path: str = ""
        self._page_index: int = 0
        self._page_count: int = 0
        self._page_w: float = 0.0
        self._page_h: float = 0.0
        self._default_dir = default_dir or os.getcwd()
        self._scale = 2.0

        v = QVBoxLayout(self)

        top = QHBoxLayout()
        self.btn_open = QPushButton("打开 PDF…")
        self.btn_prev = QPushButton("上一页")
        self.btn_next = QPushButton("下一页")
        self.lbl_page = QLabel("未打开文件")
        top.addWidget(self.btn_open)
        top.addWidget(self.btn_prev)
        top.addWidget(self.lbl_page)
        top.addWidget(self.btn_next)
        top.addStretch(1)
        v.addLayout(top)

        # 页面画布（滚动区兜底大页）
        self.scroll = QScrollArea()
        self.canvas = _PageCanvas(self._scale, self._on_rect_selected)
        self.scroll.setWidget(self.canvas)
        self.scroll.setWidgetResizable(False)
        self.scroll.setMinimumHeight(300)
        v.addWidget(self.scroll, 1)

        v.addWidget(QLabel("拖选抽到的文本（可手工微调后再加入词库）："))
        self.ed_text = QPlainTextEdit()
        self.ed_text.setMinimumHeight(90)
        self.ed_text.setPlaceholderText(
            "先打开 PDF，再在页面图上按住左键拖选；扫描件无文字层会提示。")
        v.addWidget(self.ed_text, 0)

        bb = QHBoxLayout()
        self.btn_add = QPushButton("加入强制脱敏词库")
        self.btn_add.setEnabled(False)
        self.btn_close = QPushButton("关闭")
        bb.addStretch(1)
        bb.addWidget(self.btn_add)
        bb.addWidget(self.btn_close)
        v.addLayout(bb)

        self.btn_open.clicked.connect(self._pick_pdf)
        self.btn_prev.clicked.connect(lambda: self._goto(self._page_index - 1))
        self.btn_next.clicked.connect(lambda: self._goto(self._page_index + 1))
        self.btn_add.clicked.connect(self._add_to_wordlist)
        self.btn_close.clicked.connect(self.reject)

    # ---- 文件与翻页 ----

    def _pick_pdf(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 PDF", self._default_dir, "PDF 文件 (*.pdf)")
        if not path:
            return
        try:
            # r356：页数探测也是 pdfium 调用，并入进程级锁防并发 0xc000001d。
            from .formats.pdf_handler import _pdfium_section
            import pypdfium2 as pdfium
            with _pdfium_section():
                doc = pdfium.PdfDocument(path)
                try:
                    n = len(doc)
                finally:
                    doc.close()
        except Exception as exc:
            QMessageBox.warning(self, "无法打开", f"PDF 打开失败：{exc}")
            return
        self._pdf_path = path
        self._page_count = n
        self._goto(0)

    def _goto(self, index: int) -> None:
        if not self._pdf_path:
            return
        index = max(0, min(index, self._page_count - 1))
        self._page_index = index
        img = self._render_current()
        if img is None:
            QMessageBox.warning(self, "渲染失败", "该页渲染失败（可能损坏或加密）。")
            return
        self._show_image(img)
        self.lbl_page.setText(f"第 {index + 1}/{self._page_count} 页 · 拖选取词")

    def _render_current(self):
        from .selection_mark import render_page_image
        img = render_page_image(self._pdf_path, self._page_index,
                                scale=self._scale)
        if img is None:
            return None
        # 记录页面尺寸（点），供坐标换算（渲染像素 / scale = 页面点数）。
        self._page_w = img.width() / self._scale
        self._page_h = img.height() / self._scale
        return img

    def _show_image(self, pil_img) -> None:
        data = pil_img.tobytes()
        qimg = QImage(data, pil_img.width(), pil_img.height(),
                      pil_img.width() * 3, QImage.Format_RGB888)
        self.canvas.setPixmap(QPixmap.fromImage(qimg))
        self.canvas.setFixedSize(pil_img.width(), pil_img.height())
        self.scroll.verticalScrollBar().setValue(0)
        self.scroll.horizontalScrollBar().setValue(0)

    # ---- 划选取词 ----

    def _on_rect_selected(self, widget_rect: QRect) -> None:
        from .selection_mark import widget_rect_to_pdf, extract_text_in_rect
        rect_pdf = widget_rect_to_pdf(
            (float(widget_rect.x()), float(widget_rect.y()),
             float(widget_rect.x() + widget_rect.width()),
             float(widget_rect.y() + widget_rect.height())),
            self._page_w, self._page_h, scale=self._scale)
        text = extract_text_in_rect(self._pdf_path, self._page_index, rect_pdf)
        if text is None:
            QMessageBox.information(
                self, "未抽到文本",
                "该矩形内没有文字层文本（扫描件？）。\n"
                "扫描件请改用「强制脱敏词库」对话框手工录入。")
            return
        cur = self.ed_text.toPlainText().strip()
        self.ed_text.setPlainText((cur + "\n" + text).strip() if cur else text)
        self.btn_add.setEnabled(True)

    # ---- 入词库 ----

    def _add_to_wordlist(self) -> None:
        from . import wordlist
        from .selection_mark import merge_into_wordlist

        path = wordlist.default_path()
        try:
            existing = ""
            if os.path.isfile(path):
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    existing = fh.read()
        except OSError as exc:
            QMessageBox.warning(self, "词库读取失败", f"无法读取词库文件：{exc}")
            return
        new_words = [ln.strip() for ln in
                     self.ed_text.toPlainText().splitlines() if ln.strip()]
        body, added = merge_into_wordlist(existing, new_words)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
        except OSError as exc:
            QMessageBox.warning(self, "词库保存失败",
                                f"无法写入词库文件（目录可能只读）：\n{path}\n{exc}")
            return
        QMessageBox.information(
            self, "已加入词库",
            f"提交 {len(new_words)} 个词，新增 {added} 个（重复已去重）：\n{path}\n\n"
            "跨批次持久生效，将作用于后续脱敏。")
        self.ed_text.clear()
        self.btn_add.setEnabled(False)
