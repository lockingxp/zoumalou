"""
图形界面（PySide6）。

借鉴开源同级项目（基石 jishi 的「三栏界面 + 回溯面板」、AnoniMe 的
「分页式清爽布局」）做布局重构，本轮再做一次减法：
  · 拖放区与文件列表**合并**——列表本身就是拖放区：空列表显示拖入
    提示，队列非空时直接往列表上拖即可继续追加；
  · 右侧设置区**两栏平铺**（脱敏策略 ｜ 中文 NER 同行，处理选项横跨
    下方），减少纵向堆叠，窄屏仍可滚动；
  · 底部执行栏 + 进度条 + 「处理小结」结果面板 + 日志。
脱敏与还原两个页签，参数与命令行完全一致。
"""

from __future__ import annotations

import os
import sys
import threading
from typing import List, Optional

from PySide6.QtCore import Qt, QSettings
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QPushButton,
    QTabWidget,
)

from .config import RedactConfig
from . import __version__ as _PKG_VERSION

from .gui_actions import MainWindowActionsMixin  # noqa: F401
from .gui_audit import MainWindowAuditMixin  # noqa: F401
from .gui_common import (  # noqa: F401 —— 保持 redact.gui.<旧名> 引用路径不变
    DropListWidget,
    SelectionMarkDialog,
    Worker,
    _PageCanvas,
    _asset_path,
    _dialog_button_row,
    _resolved_qss,
)
from .gui_core import MainWindowCoreMixin  # noqa: F401
from .gui_restore import MainWindowRestoreMixin  # noqa: F401
from .gui_review import MainWindowReviewMixin  # noqa: F401
from .gui_tabs import MainWindowTabsMixin  # noqa: F401
from .gui_workers import MainWindowWorkersMixin  # noqa: F401


class MainWindow(MainWindowCoreMixin, MainWindowTabsMixin,
                 MainWindowActionsMixin, MainWindowWorkersMixin,
                 MainWindowAuditMixin, MainWindowReviewMixin,
                 MainWindowRestoreMixin, QMainWindow):
    def __init__(self):
        super().__init__()
        # r329：现代化浅色主题——全局 QSS 只调颜色/圆角/字体，不动尺寸度量。
        # r338：选中态为黑色对勾/圆点（图标绝对路径运行时注入），非蓝色实心块。
        self.setStyleSheet(_resolved_qss())
        # r338：应用图标（文档脱敏 + 盾牌，随包 assets），窗口与任务栏一致。
        _ico = _asset_path("app_icon.png")
        if _ico:
            self.setWindowIcon(QIcon(_ico))
        self.setWindowTitle(f"走马楼 · 文书脱敏 v{_PKG_VERSION}")
        # r616（双视图模式）：首次运行进精简 1024×560；完整模式 1180×800。
        # 偏好存 QSettings（用户配置目录，仅一条 view_mode，非明文业务数据）。
        self._settings = QSettings("Zoumalou", "RedactView")
        # r617：首次运行协议——同意后才能继续使用。
        # r952：ZOUMALOU_HEADLESS=1（自动化测试/无显示环境）跳过模态弹窗——
        # offscreen 下 dlg.exec() 无人点击会永久阻塞（实测卡死全量回归）。
        if (not str(self._settings.value("agreement_accepted", ""))
                and not os.environ.get("ZOUMALOU_HEADLESS")):
            if not self._show_first_run_agreement():
                QApplication.quit()
                return
        saved_mode = str(self._settings.value("view_mode", "compact"))
        self._view_mode = saved_mode if saved_mode in ("compact", "full") else "compact"
        self._worker: Optional[Worker] = None
        # r436：复核页专用 Worker 槽——与主执行页 _worker 互不干扰
        # （批量运行中仍可载入映射表/生成 AI 建议，与原同步行为一致）。
        self._review_worker: Optional[Worker] = None
        # r356：已创建但尚未收到 QThread.finished 的 Worker 强引用池。
        # QThread 对象无 parent 时只靠 _worker 一个引用，线程 run() 内 emit
        # 完成信号后、run() 返回前这段窗口里置 None 会析构运行中线程 → qFatal
        # （Qt6Core 0xc0000409）。保活到 finished 真正到达才 deleteLater。
        self._retired_workers: List[Worker] = []
        # r352：暂停/恢复——批次运行中临时让出电脑。Event 被工作线程（
        # batch_runner 轮询）与主线程（按钮切换）共享，threading.Event 线程安全。
        self._pause_flag: Optional[threading.Event] = None
        # r328 / Z-0043：高级选项（脱敏质量/安全增强 + 复核双阈值）。
        # 这些 config 字段原本只能改 config.json，界面无入口；用对话框承载，
        # 不占主窗口常驻行，守住 r138 的零滚动布局。默认值全部取 RedactConfig，
        # 故未打开对话框时产物逐字节不变。
        _dc = RedactConfig()
        self._advanced: dict = {
            "overlap_trim": _dc.overlap_trim,
            "merge_same_type": _dc.merge_same_type,
            "strip_active_content": _dc.strip_active_content,
            "verify_output": _dc.verify_output,
            "context_enhance": _dc.context_enhance,
            "pdf_rasterize_scan": _dc.pdf_rasterize_scan,
            "pseudonym_randomize": _dc.pseudonym_randomize,
            "low_conf_threshold": _dc.low_conf_threshold,
            "drop_line": _dc.drop_line,
            "pending_triage": _dc.pending_triage,
            # r362：报告/命名/线程/分片与噪声修复开关
            "write_report": _dc.write_report,
            "max_workers": _dc.max_workers,
            "batch_workers": _dc.batch_workers,
            # r364：仅宽松识别可关（策略性变更）；其余三项纯 bug 修复已固化
            "loose_detection": _dc.loose_detection,
        }
        # P0 可读性（2026-11-27 用户令）：假名视觉样式（加粗/颜色/下划线/斜体）。
        # 会话级状态（与 _advanced 同模式），默认全关=产物逐字节不变；
        # 三页（脱敏/还原/复核）按钮共享同一状态源。
        self._pseudonym_style: dict = dict(_dc.pseudonym_style)
        # r543：用户自定义正则（补漏模式）。会话级状态，默认空列表=
        # 引擎行为零变化；管理对话框编辑，compile 校验+样例计时预检
        # （防 ReDoS）后才入库。
        self._custom_patterns: list = []

        tabs = QTabWidget()
        tabs.addTab(self._build_redact_tab(), "脱敏")
        tabs.addTab(self._build_restore_tab(), "还原")
        tabs.addTab(self._build_audit_tab(), "审计（r77）")
        tabs.addTab(self._build_review_tab(), "复核（r102）")
        # r107：关于页（作者 / 版权 / README / 更新记录），放最后。
        tabs.addTab(self._build_about_tab(), "关于")
        self.setCentralWidget(tabs)
        # r616：tab 栏右上角视图模式切换按钮（任何页都可一键切换）。
        self._tabs = tabs
        self._btn_view_mode = QPushButton("")
        self._btn_view_mode.setFlat(True)
        self._btn_view_mode.setCursor(Qt.PointingHandCursor)
        self._btn_view_mode.clicked.connect(self.toggle_view_mode)
        tabs.setCornerWidget(self._btn_view_mode, Qt.TopRightCorner)
        self._apply_view_mode(self._view_mode)
        self._install_tooltips()
        self._refresh_config_summary()
        # r534：样式按钮显示当前样式摘要（默认「红·粗」），让初始状态可见
        self._refresh_style_buttons()

    # —— r617：首次运行用户协议 ——

    _AGREEMENT_TEXT = (
        "走马楼（本程序）使用协议\n\n"
        "一、工具用途\n"
        "本程序为离线文档脱敏工具，用于在完全离线的环境下，"
        "对包含个人信息的执法案卷等文档进行自动化脱敏处理，"
        "以降低敏感信息在流转与公示环节的暴露风险。\n\n"
        "二、离线保证\n"
        "本程序完全离线运行，不发起任何网络请求，"
        "不联网、不上传、不下载。脱敏处理全部在本机完成，"
        "原文不离开本机。脱敏功能不依赖网络，"
        "「禁止联网」按钮为系统级兜底（Windows 防火墙出站规则）。\n\n"
        "三、产物限制\n"
        "脱敏产物不等于《个人信息保护法》意义上的匿名化。"
        "假名替换、等长遮罩等策略均可能被还原或推断，"
        "对外公示前须人工复核。AI 辅助建议为本地规则生成，"
        "不保证准确采纳，采纳与否由使用者判断。\n\n"
        "四、数据处理\n"
        "默认不生成映射表（产物不可还原）。生成映射表时，"
        "映射表为加密文件，凭密码可还原原文；映射表与脱敏稿"
        "须分开保管，不得随脱敏稿一同外发。原文不落盘为脱敏产物，"
        "但原始输入文件仍保留在磁盘，使用者须自行妥善保管。\n\n"
        "五、使用者责任\n"
        "使用者须确保脱敏后的产物在对外流转前经过人工复核。"
        "本程序不替代法律判断，不保证脱敏产物的合规性。"
        "使用者对脱敏产物的用途与流转承担全部责任。\n\n"
        "六、同意\n"
        "点击「同意并继续」即表示您已阅读并理解上述条款，"
        "同意按上述约定使用本程序。点击「不同意并退出」则不启动程序。"
    )




def launch() -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    win = MainWindow()
    win.show()
    return app.exec()

