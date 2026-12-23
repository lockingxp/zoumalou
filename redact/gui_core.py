"""MainWindow Core Mixin——J-0321 从 gui.py 逐字节拆出（r0412 上帝文件治理）。

窗口骨架/视图模式/设置/日志/配置组装。方法体与拆分前逐字节一致；运行时由 MainWindow 组合继承。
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


class MainWindowCoreMixin:

    def _show_first_run_agreement(self) -> bool:
        """首次运行用户协议弹窗。同意返回 True，不同意返回 False。"""
        dlg = QDialog(self)
        dlg.setWindowTitle("首次运行 · 用户协议")
        dlg.setFixedWidth(560)
        dlg.setFixedHeight(520)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(8)

        title = QLabel("走马楼 使用协议")
        title.setStyleSheet(
            "QLabel{font-size:15px;font-weight:700;color:#1f2329;}"
        )
        lay.addWidget(title)

        body = QLabel(self._AGREEMENT_TEXT)
        body.setWordWrap(True)
        body.setStyleSheet(
            "QLabel{font-size:12px;color:#1f2329;"
            "background:#f7f8fa;border:1px solid #e0e3e8;"
            "border-radius:6px;padding:10px 12px;}"
        )
        body.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        body.setMinimumHeight(360)
        lay.addWidget(body, 1)

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        btn_disagree = QPushButton("不同意并退出")
        btn_disagree.setStyleSheet(
            "QPushButton{background:#e0e3e8;color:#1f2329;"
            "padding:8px 16px;border:1px solid #c5c8ce;border-radius:6px;}"
            "QPushButton:hover{background:#d0d3d8;}")
        btn_agree = QPushButton("同意并继续")
        btn_agree.setStyleSheet(
            "QPushButton{background:#3370ff;color:#ffffff;"
            "font-weight:700;padding:8px 16px;border:none;border-radius:6px;}"
            "QPushButton:hover{background:#2860e0;}")
        btn_agree.setDefault(True)
        row.addWidget(btn_disagree)
        row.addStretch(1)
        row.addWidget(btn_agree)
        lay.addLayout(row)

        btn_disagree.clicked.connect(dlg.reject)
        btn_agree.clicked.connect(dlg.accept)
        if dlg.exec() == QDialog.Accepted:
            self._settings.setValue("agreement_accepted", True)
            return True
        return False

    def _log(self, msg: str) -> None:
        self.log.append(msg)

    # ------------------------------------------------------------ 构建配置


    def _config_from_ui(self) -> RedactConfig:
        cfg = RedactConfig()
        cfg.strategy = self._strategy_value()
        cfg.mask_char = (self.ed_mask_char.text() or "＊").strip()[:1] or "＊"
        cfg.recursive = self.ck_recursive.isChecked()
        cfg.use_ocr = self.ck_ocr.isChecked()
        cfg.clean_metadata = self.ck_meta.isChecked()
        cfg.pdf_mode = self.cb_pdf_mode.currentData() or "clean"
        # 0 表示自动（r73：按物理内存在 redact_pdf 选取 180/200/240），>0 手动覆盖
        cfg.pdf_dpi = self.sp_pdf_dpi.value() or None
        cfg.use_com = self.ck_com.isChecked()
        # r447：PDF/OFD 始终处理（GUI 不再暴露开关，内部字段写死 False）；
        # 扫描件开关统一管独立图片文件（skip_images）与 PDF 扫描页（use_ocr
        # 为总闸，见 ck_ocr 联动）。OCR 关闭时扫描件开关已被联动取消。
        cfg.skip_images = not self.ck_process_scans.isChecked()
        # r448：GUI 扫描件开关同时管独立图片与 PDF 扫描页
        cfg.skip_scan_pages = not self.ck_process_scans.isChecked()
        cfg.skip_pdf = False
        cfg.skip_ofd = False
        cfg.detect_seals = self.ck_detect_seals.isChecked()
        cfg.ocr_sidecar = self.ck_ocr_sidecar.isChecked()          # 扫描型 PDF
        cfg.ocr_sidecar_images = self.ck_ocr_sidecar_images.isChecked()  # 独立图片
        # r140：单下拉三态 → material_routing / material_profile 两个字段。
        # 选「自动判定」或具体模板都会隐含开启路由，关闭则两者归零。
        _mprofile = str(self.cb_material_profile.currentData() or "")
        if _mprofile not in ("", "__AUTO__"):
            from . import material as _material

            if _mprofile not in _material.PROFILES:
                _mprofile = ""  # 非法 key 回退关闭，绝不传到 pipeline
        cfg.material_routing = _mprofile != ""
        cfg.material_profile = "" if _mprofile == "__AUTO__" else _mprofile
        cfg.formula_transform = self.ck_formula_transform.isChecked()
        cfg.face_mode = self.cb_face_mode.currentData() or "off"
        # P0 可读性：假名样式（r534 默认红色加粗；显式全关=产物逐字节不变）
        cfg.pseudonym_style = dict(self._pseudonym_style)
        cfg.write_mapping = self.ck_write_mapping.isChecked()
        cfg.use_ner = self.cb_ner.currentData() or "auto"
        # r328 / Z-0043：高级选项对话框状态（未调整时全部 = RedactConfig 默认值）
        cfg.overlap_trim = bool(self._advanced["overlap_trim"])
        cfg.merge_same_type = bool(self._advanced["merge_same_type"])
        cfg.strip_active_content = bool(self._advanced["strip_active_content"])
        cfg.verify_output = bool(self._advanced["verify_output"])
        cfg.context_enhance = bool(self._advanced["context_enhance"])
        cfg.pdf_rasterize_scan = bool(self._advanced["pdf_rasterize_scan"])
        cfg.pseudonym_randomize = bool(self._advanced["pseudonym_randomize"])
        cfg.low_conf_threshold = float(self._advanced["low_conf_threshold"])
        cfg.drop_line = float(self._advanced["drop_line"])
        cfg.pending_triage = str(self._advanced.get("pending_triage", "off"))
        # r362：新开关贯通（报告/命名/线程/分片/噪声修复）
        cfg.write_report = bool(self._advanced["write_report"])
        # r465：开关移到第一屏处理选项，读点随迁（高级对话框不再有此项）
        cfg.redact_filenames = self.ck_redact_filenames.isChecked()
        cfg.max_workers = int(self._advanced["max_workers"])
        cfg.batch_workers = int(self._advanced["batch_workers"])
        cfg.batch_shard_threshold = int(getattr(self, "_shard_threshold", 100))
        cfg.batch_shard_size_mb = float(getattr(self, "_shard_size_mb", 1024.0))
        # r364：仅宽松识别可关；其余三项纯 bug 修复已固化无开关
        cfg.loose_detection = bool(self._advanced["loose_detection"])
        # r543：用户自定义正则（补漏模式）——会话级列表直传引擎
        cfg.custom_patterns = [dict(x) for x in self._custom_patterns]
        # 实体类型：勾选集合即 cfg.enabled（全不勾 = 不脱敏任何类型）
        cfg.enabled = [t for t, ck in self.ck_types.items() if ck.isChecked()]
        cfg.officer_names = [x.strip() for x in self.ed_officers.text().split(",") if x.strip()]
        # r109：白名单由逗号文本框改为词库文件（豁免词库.txt），与黑名单统一；
        # 文件不存在 = 空白名单（零行为）。 Officers 仍用逗号分隔的文本框。
        from . import wordlist

        try:
            cfg.whitelist = wordlist.load(
                wordlist.default_path(wordlist.WHITELIST_FILENAME))
        except OSError:
            cfg.whitelist = []
        cfg.password = self.ed_password.text()
        if cfg.strategy == "per_type":
            # r409：权威映射在 config 层（default_per_type_strategy），
            # View 不再内联业务字典。
            from .config import default_per_type_strategy
            cfg.per_type_strategy = default_per_type_strategy()
        return cfg

    # ------------------------------------------------------------ 执行


    def closeEvent(self, event) -> None:
        """r356：关窗前先取消并等待线程退出，杜绝「析构运行中 QThread」。

        没有这个守卫时，用户在批次/复核运行中点 X：最后一个窗口关闭 →
        app.exec() 返回 → MainWindow 析构 → 其持有的 _worker / _retired_workers
        析构仍在运行的 QThread → 与完成回调同款 0xc0000409 fastfail。
        同时保证暂停态子进程被恢复/终止，不留挂起孤儿。
        """
        live = [w for w in self._retired_workers if w.isRunning()]
        if live:
            # 先清暂停标志，让 batch_runner 的暂停循环恢复或走取消分支；
            # 再置 cancel，等当前文件边界/kill 收尾。
            if self._pause_flag is not None:
                self._pause_flag.clear()
            for w in live:
                w.cancel()
            # 上限 12s：单个子进程 kill+wait 上限 10s，留 2s 给线程收尾。
            # wait 会阻塞 GUI 线程，但这是在窗口关闭路径，必须等线程结束。
            stuck = [w for w in live if not w.wait(12000)]
            if stuck:
                # 线程仍未退出：绝对不能放行析构（会重演 0xc0000409）。
                # 拒绝本次关闭，提示用户稍后重试；任务已在取消中，很快会结束。
                QTimer.singleShot(
                    0, lambda: QMessageBox.information(
                        self, "请稍候",
                        "后台任务仍在收尾，窗口暂不关闭。\n"
                        "已发送取消请求，请等几秒后重试关闭窗口。"))
                event.ignore()
                return
        event.accept()

    # ------------------------------------------------------------ 还原
