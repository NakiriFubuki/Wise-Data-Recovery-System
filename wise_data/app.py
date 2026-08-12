#!/usr/bin/env python3
"""
Wise Data Recovery — Unified PC + Mobile Forensic Desktop (PySide6)

Launch (only one entry point):
  Double-click START_HERE.bat in the project root.
  (run_app.bat redirects there — do not use both.)

Do NOT use bare "python app.py" if it points to WindowsApps stub.
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import traceback
from datetime import datetime
from typing import List, Optional

BUILD_ID = "fix-2026-07-17q"
BUILD_NOTE = (
    "Wise Data Recovery\n"
    "Build: {}\n\n"
    "Always start with START_HERE.bat — it closes any old window and loads this build."
).format(BUILD_ID)

if "WindowsApps" in (sys.executable or "").replace("/", "\\"):
    print(
        "[boot] FATAL: Windows Store Python stub.\nUse: py -3 app.py",
        file=sys.stderr,
        flush=True,
    )
    try:
        input("Press Enter to close...")
    except Exception:
        pass
    sys.exit(9009)

try:
    from core_engine import (
        IMAGE_EXTS,
        INTEGRITY_BADGE_BG,
        INTEGRITY_COLORS,
        INTEGRITY_EXCELLENT,
        INTEGRITY_LABELS,
        INTEGRITY_PARTIAL,
        INTEGRITY_ROW_TINTS,
        INTEGRITY_UNRECOVERABLE,
        INTEGRITY_UNKNOWN,
        MEDIA_EXTS,
        PHONE_GALLERY_DIR,
        PREVIEW_CACHE_MAX_BYTES,
        PREVIEW_READ_MAX_BYTES,
        AdbClient,
        PreviewEngine,
        RecoveredFile,
        ScanWorker,
        VIDEO_EXTS,
        assess_recovery_integrity,
        cleanup_wise_temp_cache,
        GOOGLE_PHOTOS_TRASH_URL,
        ensure_local_adb,
        find_local_adb,
        format_bytes,
        image_payload_complete,
        is_admin,
        is_mobile_device_rooted,
        list_adb_devices,
        list_fixed_drives,
        drive_type_label,
        format_drive_display_name,
        media_bytes_are_preview_stub,
        refresh_adb_devices_robust,
        normalize_integrity_tier,
        recover_files_with_phone_sync,
        restore_recovered_to_desktop,
        sort_recovered_by_timeline,
        sync_hot_vault_once,
        sync_phone_shadow_once,
        protect_live_camera_now,
        get_mobile_oem_profile,
        mobile_oem_hint_text,
        probe_mobile_shell_caps,
        validate_recovered_content,
        validate_recovered_content_detail,
        _maybe_store_cached_data,
        _safe_read_file_bytes,
    )
except Exception:
    print("[boot] FAILED to import core_engine:", file=sys.stderr, flush=True)
    traceback.print_exc()
    sys.exit(1)

try:
    from PySide6.QtCore import Qt, Signal, QObject, QTimer, QByteArray, QPoint, QUrl
    from PySide6.QtGui import (
        QColor,
        QBrush,
        QPalette,
        QPixmap,
        QImage,
        QFont,
        QPainter,
        QPen,
        QPolygon,
        QDesktopServices,
    )
    from PySide6.QtWidgets import (
        QApplication,
        QAbstractItemView,
        QButtonGroup,
        QCheckBox,
        QComboBox,
        QDialog,
        QFileDialog,
        QFrame,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLayout,
        QLineEdit,
        QMainWindow,
        QMessageBox,
        QPushButton,
        QProgressBar,
        QRadioButton,
        QScrollArea,
        QSizePolicy,
        QSplitter,
        QStackedWidget,
        QTableWidget,
        QTableWidgetItem,
        QVBoxLayout,
        QWidget,
    )
except Exception:
    print("[boot] FAILED to import PySide6:", file=sys.stderr, flush=True)
    traceback.print_exc()
    print("\nInstall with:\n  py -3 -m pip install PySide6\n", file=sys.stderr)
    sys.exit(1)


_MESSAGEBOX_STYLE = """
QDialog#WiseStyledDialog {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #f8fbff, stop:1 #eef5ff);
}
QDialog#WiseStyledDialog QLabel#titleLabel {
    color: #0f2744;
    font-size: 16px;
    font-weight: 700;
    padding: 4px 0 8px 0;
}
QDialog#WiseStyledDialog QLabel#bodyLabel {
    color: #334155;
    font-size: 14px;
    line-height: 1.5;
    padding: 4px 0 12px 0;
    background-color: transparent;
}
QDialog#WiseStyledDialog QPushButton {
    background-color: #2563eb;
    color: #ffffff;
    border: none;
    border-radius: 10px;
    padding: 9px 28px;
    font-size: 13px;
    font-weight: 600;
    min-width: 96px;
}
QDialog#WiseStyledDialog QPushButton:hover {
    background-color: #1d4ed8;
}
QDialog#WiseStyledDialog QPushButton#secondaryBtn {
    background-color: #e2e8f0;
    color: #1e293b;
}
QDialog#WiseStyledDialog QPushButton#secondaryBtn:hover {
    background-color: #cbd5e1;
}
"""


def show_styled_message(
    parent: QWidget,
    title: str,
    message: str,
    *,
    icon: QMessageBox.Icon = QMessageBox.Icon.Information,
    buttons: QMessageBox.StandardButton = QMessageBox.StandardButton.Ok,
    default_button: Optional[QMessageBox.StandardButton] = None,
) -> int:
    """
    Always-readable light dialog matching the blue-white app theme.
    """
    del icon  # kept for call-site compatibility; we never show the system ? icon
    dlg = QDialog(parent)
    dlg.setObjectName("WiseStyledDialog")
    dlg.setWindowTitle(title)
    dlg.setWindowModality(Qt.ApplicationModal)
    dlg.setMinimumWidth(520)
    dlg.setMinimumHeight(200)
    dlg.setStyleSheet(_MESSAGEBOX_STYLE)
    dlg.setStyle(QApplication.style())
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(248, 251, 255))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(15, 39, 68))
    pal.setColor(QPalette.ColorRole.Base, QColor(255, 255, 255))
    pal.setColor(QPalette.ColorRole.Text, QColor(51, 65, 85))
    pal.setColor(QPalette.ColorRole.Button, QColor(37, 99, 235))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(255, 255, 255))
    dlg.setPalette(pal)
    dlg.setAutoFillBackground(True)

    layout = QVBoxLayout(dlg)
    layout.setContentsMargins(22, 18, 22, 18)
    layout.setSpacing(10)

    title_lbl = QLabel(title)
    title_lbl.setObjectName("titleLabel")
    title_lbl.setWordWrap(True)
    title_lbl.setStyleSheet("color:#0f2744; font-size:16px; font-weight:700;")
    layout.addWidget(title_lbl)

    body = QLabel(message)
    body.setObjectName("bodyLabel")
    body.setWordWrap(True)
    body.setStyleSheet("color:#334155; font-size:14px; background:transparent;")
    body.setTextInteractionFlags(Qt.TextSelectableByMouse)
    layout.addWidget(body)

    row = QHBoxLayout()
    row.addStretch(1)
    result_box: dict = {"value": int(QMessageBox.StandardButton.Cancel)}

    def _add_btn(
        label: str,
        role: QMessageBox.StandardButton,
        *,
        secondary: bool = False,
        default: bool = False,
    ) -> None:
        btn = QPushButton(label)
        if secondary:
            btn.setObjectName("secondaryBtn")
            btn.setStyleSheet(
                "background:#e2e8f0; color:#1e293b; border:none; border-radius:10px;"
                "padding:9px 28px; font-size:13px; font-weight:600; min-width:96px;"
            )
        else:
            btn.setStyleSheet(
                "background:#2563eb; color:#fff; border:none; border-radius:10px;"
                "padding:9px 28px; font-size:13px; font-weight:600; min-width:96px;"
            )
        if default:
            btn.setDefault(True)
            btn.setFocus()

        def _click(checked: bool = False, r: QMessageBox.StandardButton = role) -> None:
            result_box["value"] = int(r)
            dlg.accept()

        btn.clicked.connect(_click)
        row.addWidget(btn)

    yes = QMessageBox.StandardButton.Yes
    no = QMessageBox.StandardButton.No
    ok = QMessageBox.StandardButton.Ok
    cancel = QMessageBox.StandardButton.Cancel
    has_yes = bool(int(buttons) & int(yes))
    has_no = bool(int(buttons) & int(no))
    has_ok = bool(int(buttons) & int(ok)) or (not has_yes and not has_no)
    has_cancel = bool(int(buttons) & int(cancel))

    if has_yes:
        _add_btn(
            "Yes",
            yes,
            default=(default_button == yes) or (default_button is None and not has_no),
        )
    if has_no:
        _add_btn(
            "No",
            no,
            secondary=True,
            default=(default_button == no),
        )
    if has_ok and not has_yes:
        _add_btn("OK", ok, default=True)
    if has_cancel and not has_no:
        _add_btn("Cancel", cancel, secondary=True)

    layout.addLayout(row)
    dlg.exec()
    return int(result_box["value"])


def show_sweet_info(parent: QWidget, title: str, message: str) -> None:
    """SweetAlert2-style gentle info dialog (Qt-native)."""
    show_styled_message(parent, title, message)


class GuiBridge(QObject):
    progress = Signal(int, str)
    found = Signal(object)
    finished = Signal(object, object)
    protection_status = Signal(str)


# IMPORTANT: every interactive control must set an explicit `color`.
# Invalid CSS like text-transform breaks Qt stylesheet parsing on some builds,
# which made radio/button labels disappear (looking like empty sliders/bars).
STYLESHEET = """
QMainWindow, QWidget#central, QScrollArea#scroll, QScrollArea#scroll > QWidget > QWidget {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #f0f7ff, stop:0.45 #ffffff, stop:1 #e8f2fc);
    color: #0f2744;
    font-family: "Segoe UI";
    font-size: 13px;
}
QLabel {
    color: #0f2744;
    background: transparent;
}
QLabel#brand {
    font-size: 24px;
    font-weight: 700;
    color: #0b3d91;
    letter-spacing: 0.2px;
}
QLabel#subtitle {
    color: #5b6b7c;
    font-size: 12px;
}
QLabel#fieldLabel {
    color: #3d5a80;
    font-size: 11px;
    font-weight: 700;
}
QFrame#card {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #ffffff, stop:1 #f5f9ff);
    border: 1px solid #c5daf5;
    border-radius: 14px;
}
QFrame#cardSection {
    background-color: #ffffff;
    border: 1px solid #d7e6f8;
    border-radius: 12px;
}
QLabel#sectionTitle {
    color: #0b3d91;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 0.4px;
    padding: 2px 0 4px 0;
}
QLabel#hintBox {
    color: #475569;
    font-size: 12px;
    background-color: #f0f7ff;
    border: 1px solid #dbeafe;
    border-radius: 10px;
    padding: 10px 12px;
}
QComboBox {
    background-color: #ffffff;
    border: 1px solid #b7d0ef;
    border-radius: 8px;
    padding: 8px 12px;
    color: #0f2744;
    min-height: 28px;
}
QComboBox:hover {
    border: 1px solid #60a5fa;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    color: #0f2744;
    border: 1px solid #c5daf5;
    selection-background-color: #dbeafe;
    selection-color: #0f2744;
}
QLineEdit {
    background-color: #ffffff;
    border: 1px solid #b7d0ef;
    border-radius: 8px;
    padding: 8px 12px;
    color: #0f2744;
    min-height: 28px;
    selection-background-color: #bfdbfe;
}
QLineEdit:focus {
    border: 1px solid #2563eb;
}
QLineEdit::placeholder {
    color: #94a3b8;
}
QLineEdit#searchBar {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #ffffff, stop:1 #f0f7ff);
    border: 1px solid #93c5fd;
    border-radius: 10px;
    padding: 10px 14px;
    color: #0f2744;
    font-size: 14px;
    min-height: 32px;
}
QLineEdit#searchBar:focus {
    border: 1px solid #2563eb;
}
QRadioButton {
    color: #1e3a5f;
    background-color: transparent;
    border: none;
    padding: 6px 4px;
    spacing: 10px;
    min-height: 26px;
}
QRadioButton::indicator {
    width: 16px;
    height: 16px;
    border-radius: 8px;
    border: 2px solid #93c5fd;
    background-color: #ffffff;
}
QRadioButton::indicator:checked {
    border: 2px solid #2563eb;
    background-color: #2563eb;
}
QRadioButton:checked {
    color: #1d4ed8;
    font-weight: 600;
}
QCheckBox {
    color: #1e3a5f;
    background-color: transparent;
    spacing: 10px;
    padding: 4px;
    min-height: 26px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 2px solid #93c5fd;
    background-color: #ffffff;
}
QCheckBox::indicator:checked {
    border: 2px solid #2563eb;
    background-color: #2563eb;
}
QPushButton {
    color: #ffffff;
    border-radius: 10px;
    padding: 10px 16px;
    font-weight: 600;
    min-height: 36px;
}
QPushButton#primary {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #3b82f6, stop:1 #2563eb);
    border: none;
    color: #ffffff;
}
QPushButton#primary:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #60a5fa, stop:1 #3b82f6);
}
QPushButton#primary:disabled {
    background-color: #cbd5e1;
    color: #94a3b8;
}
QPushButton#secondary {
    background-color: #ffffff;
    border: 1px solid #93c5fd;
    color: #1d4ed8;
}
QPushButton#secondary:hover {
    background-color: #eff6ff;
    border: 1px solid #60a5fa;
}
QPushButton#danger {
    background-color: #fee2e2;
    border: 1px solid #fca5a5;
    color: #b91c1c;
}
QPushButton#danger:hover {
    background-color: #fecaca;
}
QProgressBar {
    background-color: #e2eefc;
    border: 1px solid #bfdbfe;
    border-radius: 8px;
    text-align: center;
    color: #1e3a5f;
    min-height: 22px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #60a5fa, stop:1 #2563eb);
    border-radius: 7px;
}
QTableWidget {
    background-color: #ffffff;
    alternate-background-color: #f8fbff;
    border: 1px solid #c5daf5;
    border-radius: 12px;
    gridline-color: #e2e8f0;
    color: #0f2744;
    selection-background-color: #dbeafe;
    selection-color: #0f2744;
}
QTableWidget::item {
    color: #0f2744;
    padding: 4px 8px;
}
QTableWidget::item:selected {
    background-color: #bfdbfe;
    color: #0f2744;
}
QHeaderView::section {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #eff6ff, stop:1 #dbeafe);
    color: #1e3a5f;
    padding: 8px;
    border: none;
    border-bottom: 1px solid #93c5fd;
    font-weight: 700;
}
QLabel#statusPill {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #dbeafe, stop:1 #bfdbfe);
    color: #1d4ed8;
    border: 1px solid #93c5fd;
    border-radius: 12px;
    padding: 5px 12px;
    font-size: 11px;
    font-weight: 700;
}
QSplitter::handle {
    background-color: #bfdbfe;
    width: 2px;
}
QScrollBar:vertical {
    background: #eff6ff;
    width: 10px;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #93c5fd;
    border-radius: 5px;
    min-height: 24px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
"""


class MainWindow(QMainWindow):
    COLS = [
        "",
        "Name",
        "Time Deleted / Created",
        "Ext",
        "Size",
        "Meta",
        "Signature",
        "Integrity / Recovery Chance",
        "Source",
    ]
    _RESULT_FILTER_MODES = ("all", "images", "media")
    _INTEGRITY_FILTER_MODES = (
        "all",
        INTEGRITY_EXCELLENT,
        "recoverable",
        INTEGRITY_PARTIAL,
        INTEGRITY_UNRECOVERABLE,
    )

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"Wise Data Recovery [{BUILD_ID}]")
        self.resize(1240, 820)
        self.setMinimumSize(1000, 680)

        self._bridge = GuiBridge()
        self._bridge.progress.connect(self._on_progress)
        self._bridge.found.connect(self._on_found)
        self._bridge.finished.connect(self._on_finished)
        self._bridge.protection_status.connect(self._on_protection_status)

        self._worker: Optional[ScanWorker] = None
        self._auto_protect_stop = threading.Event()
        self._auto_protect_thread: Optional[threading.Thread] = None
        self._auto_protect_serial = ""
        self._files: List[RecoveredFile] = []
        self._visible: List[RecoveredFile] = []
        self._output_dir: Optional[str] = None
        self._syncing_checks = False  # prevent recursion while mirroring selection

        central = QWidget()
        central.setObjectName("central")
        scroll = QScrollArea()
        scroll.setObjectName("scroll")
        scroll.setWidget(central)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setCentralWidget(scroll)
        root = QVBoxLayout(central)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(16)

        def _make_section(title: str) -> tuple:
            wrap = QFrame()
            wrap.setObjectName("cardSection")
            lay = QVBoxLayout(wrap)
            lay.setContentsMargins(16, 14, 16, 14)
            lay.setSpacing(10)
            title_lbl = QLabel(title)
            title_lbl.setObjectName("sectionTitle")
            lay.addWidget(title_lbl)
            return wrap, lay

        # ---------- Header ----------
        head = QHBoxLayout()
        head.setSpacing(12)
        brand_box = QVBoxLayout()
        brand_box.setSpacing(4)
        brand = QLabel("Wise Data Recovery")
        brand.setObjectName("brand")
        sub = QLabel(
            "Unified forensic suite · PC raw volume + Android ADB"
            + (" · Administrator" if is_admin() else " · Standard user")
        )
        sub.setObjectName("subtitle")
        brand_box.addWidget(brand)
        brand_box.addWidget(sub)
        head.addLayout(brand_box, 1)
        self.status_pill = QLabel("Ready")
        self.status_pill.setObjectName("statusPill")
        self.status_pill.setAlignment(Qt.AlignCenter)
        self.status_pill.setMinimumWidth(88)
        head.addWidget(self.status_pill, 0, Qt.AlignTop)
        root.addLayout(head)

        # Outer shell card holding setup sections
        shell = QFrame()
        shell.setObjectName("card")
        shell.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
        shell_l = QVBoxLayout(shell)
        shell_l.setContentsMargins(14, 14, 14, 14)
        shell_l.setSpacing(12)

        # ---------- 1) Scan source ----------
        sec1, s1 = _make_section("1 · SCAN SOURCE")
        tgt_row = QHBoxLayout()
        tgt_row.setSpacing(18)
        self.target_group = QButtonGroup(self)
        self.radio_pc = QRadioButton("PC Disk / U-Disk")
        self.radio_mobile = QRadioButton("Mobile Phone (via USB)")
        self.radio_pc.setChecked(True)
        self.target_group.addButton(self.radio_pc, 0)
        self.target_group.addButton(self.radio_mobile, 1)
        self.radio_pc.toggled.connect(self._on_target_changed)
        tgt_row.addWidget(self.radio_pc)
        tgt_row.addWidget(self.radio_mobile)
        tgt_row.addStretch(1)
        s1.addLayout(tgt_row)

        self.target_stack = QStackedWidget()
        self.target_stack.setMinimumHeight(72)

        pc_page = QWidget()
        pc_l = QVBoxLayout(pc_page)
        pc_l.setContentsMargins(0, 4, 0, 0)
        pc_l.setSpacing(6)
        dl = QLabel("PHYSICAL DRIVE")
        dl.setObjectName("fieldLabel")
        self.drive_combo = QComboBox()
        self.drive_combo.setToolTip(
            "Choose which drive to scan.\n"
            "Shows: letter · volume name · Fixed/USB · size\n"
            "Plug in a USB drive, then click Refresh."
        )
        drive_row = QHBoxLayout()
        drive_row.setSpacing(8)
        self.btn_refresh_drives = QPushButton("Refresh")
        self.btn_refresh_drives.setObjectName("secondary")
        self.btn_refresh_drives.setMaximumWidth(96)
        self.btn_refresh_drives.setToolTip("Rescan letters — plug in USB then click Refresh")
        self.btn_refresh_drives.clicked.connect(self._reload_drives)
        self._reload_drives()
        drive_row.addWidget(self.drive_combo, 1)
        drive_row.addWidget(self.btn_refresh_drives)
        pc_l.addWidget(dl)
        pc_l.addLayout(drive_row)
        self.target_stack.addWidget(pc_page)

        mob_page = QWidget()
        mob_l = QVBoxLayout(mob_page)
        mob_l.setContentsMargins(0, 4, 0, 0)
        mob_l.setSpacing(6)
        ml = QLabel("ADB DEVICE (USB)")
        ml.setObjectName("fieldLabel")
        mob_row = QHBoxLayout()
        mob_row.setSpacing(8)
        self.device_combo = QComboBox()
        self.btn_refresh_adb = QPushButton("Refresh adb devices")
        self.btn_refresh_adb.setObjectName("secondary")
        self.btn_refresh_adb.clicked.connect(
            lambda: self.refresh_adb_devices(restart_server=True)
        )
        mob_row.addWidget(self.device_combo, 1)
        self.device_combo.currentIndexChanged.connect(lambda _i: self._update_hint())
        mob_row.addWidget(self.btn_refresh_adb)
        mob_l.addWidget(ml)
        mob_l.addLayout(mob_row)
        self.adb_status = QLabel("Click Refresh to detect phones (adb devices)")
        self.adb_status.setObjectName("subtitle")
        self.adb_status.setWordWrap(True)
        mob_l.addWidget(self.adb_status)
        self.target_stack.addWidget(mob_page)
        s1.addWidget(self.target_stack)
        shell_l.addWidget(sec1)

        # ---------- 2) Scan mode + tools ----------
        sec2, s2 = _make_section("2 · SCAN MODE")
        mode_row = QHBoxLayout()
        mode_row.setSpacing(14)
        self.mode_group = QButtonGroup(self)
        self.radio_quick = QRadioButton("Quick Scan")
        self.radio_just = QRadioButton("Just Deleted (7 days)")
        self.radio_maximum = QRadioButton("Maximum Non-Root")
        self.radio_deep = QRadioButton("Deep Scan / Forensic Extraction")
        self.radio_quick.setChecked(True)
        self.mode_group.addButton(self.radio_quick, 0)
        self.mode_group.addButton(self.radio_just, 1)
        self.mode_group.addButton(self.radio_maximum, 2)
        self.mode_group.addButton(self.radio_deep, 3)
        mode_row.addWidget(self.radio_quick)
        mode_row.addWidget(self.radio_just)
        mode_row.addWidget(self.radio_maximum)
        mode_row.addWidget(self.radio_deep)
        mode_row.addStretch(1)
        s2.addLayout(mode_row)

        hint_lab = QLabel("NAME HINT (optional)")
        hint_lab.setObjectName("fieldLabel")
        s2.addWidget(hint_lab)
        self.name_hint_edit = QLineEdit()
        self.name_hint_edit.setPlaceholderText(
            "Optional keyword boost — leave empty to list all deleted user files"
        )
        s2.addWidget(self.name_hint_edit)

        cloud_row = QHBoxLayout()
        cloud_row.setSpacing(8)
        self.btn_cloud_check = QPushButton("Cloud / Checklist (Google Photos Trash)")
        self.btn_cloud_check.setObjectName("secondary")
        self.btn_cloud_check.clicked.connect(self.show_cloud_checklist)
        cloud_row.addWidget(self.btn_cloud_check)
        self.btn_delete_guard = QPushButton("Auto Protection (always on)")
        self.btn_delete_guard.setObjectName("secondary")
        self.btn_delete_guard.setToolTip(
            "Starts automatically for an authorized phone and keeps PC vault copies.\n"
            "Click for the focused 10-minute live results view."
        )
        self.btn_delete_guard.clicked.connect(self.start_hot_vault_guard)
        cloud_row.addWidget(self.btn_delete_guard)
        self.btn_desktop_guard = QPushButton("Desktop Guard (Shift+Delete 100%)")
        self.btn_desktop_guard.setObjectName("secondary")
        self.btn_desktop_guard.setToolTip(
            "Hot-backup Desktop files first, then Shift+Delete. Vanished files appear as 100% full copies."
        )
        self.btn_desktop_guard.clicked.connect(self.start_desktop_guard)
        cloud_row.addWidget(self.btn_desktop_guard)
        cloud_row.addStretch(1)
        s2.addLayout(cloud_row)

        self.hint = QLabel("")
        self.hint.setObjectName("hintBox")
        self.hint.setWordWrap(True)
        s2.addWidget(self.hint)
        self._update_hint()
        shell_l.addWidget(sec2)

        # ---------- 3) Filters + recover options ----------
        sec3, s3 = _make_section("3 · FILTERS & RECOVERY")
        filter_grid = QHBoxLayout()
        filter_grid.setSpacing(12)
        left_f = QVBoxLayout()
        left_f.setSpacing(4)
        fl = QLabel("RESULT FILTER")
        fl.setObjectName("fieldLabel")
        self.filter_combo = QComboBox()
        self.filter_combo.addItem("All files", "all")
        self.filter_combo.addItem("Images only (jpg/png/gif)", "images")
        self.filter_combo.addItem("Images + PDF/Video", "media")
        self.filter_combo.currentIndexChanged.connect(self.apply_filter)
        left_f.addWidget(fl)
        left_f.addWidget(self.filter_combo)
        right_f = QVBoxLayout()
        right_f.setSpacing(4)
        il = QLabel("FILTER BY INTEGRITY")
        il.setObjectName("fieldLabel")
        self.integrity_combo = QComboBox()
        self.integrity_combo.addItem("All integrity levels", "all")
        self.integrity_combo.addItem("Green only — 100% Fully Recoverable", INTEGRITY_EXCELLENT)
        self.integrity_combo.addItem("Yellow+Green — hide Unrecoverable", "recoverable")
        self.integrity_combo.addItem("Yellow — Partial Recovery (50%)", INTEGRITY_PARTIAL)
        self.integrity_combo.addItem("Red — Unrecoverable only", INTEGRITY_UNRECOVERABLE)
        self.integrity_combo.currentIndexChanged.connect(self.apply_filter)
        right_f.addWidget(il)
        right_f.addWidget(self.integrity_combo)
        filter_grid.addLayout(left_f, 1)
        filter_grid.addLayout(right_f, 1)
        s3.addLayout(filter_grid)

        self.chk_sync_phone = QCheckBox(
            f"Synchronize recovered files back to Mobile Phone Gallery ({PHONE_GALLERY_DIR})"
        )
        self.chk_sync_phone.setChecked(False)
        self.chk_sync_phone.setEnabled(False)
        s3.addWidget(self.chk_sync_phone)
        self.chk_restore_desktop = QCheckBox(
            "Also restore PC Recycle / Desktop deletes back to your Desktop folder"
        )
        self.chk_restore_desktop.setChecked(True)
        self.chk_restore_desktop.setEnabled(True)
        s3.addWidget(self.chk_restore_desktop)

        out_lab = QLabel("RECOVERY FOLDER")
        out_lab.setObjectName("fieldLabel")
        s3.addWidget(out_lab)
        out_row = QHBoxLayout()
        out_row.setSpacing(8)
        self.output_path_edit = QLineEdit()
        self.output_path_edit.setReadOnly(True)
        self.output_path_edit.setPlaceholderText(
            "Choose where recovered files are saved (required before Recover)"
        )
        self.btn_out = QPushButton("Browse...")
        self.btn_out.setObjectName("secondary")
        self.btn_out.setToolTip("Pick the folder where checked files will be recovered")
        self.btn_out.clicked.connect(self.pick_output)
        out_row.addWidget(self.output_path_edit, 1)
        out_row.addWidget(self.btn_out)
        s3.addLayout(out_row)
        shell_l.addWidget(sec3)

        # ---------- 4) Actions ----------
        sec4, s4 = _make_section("4 · ACTIONS")
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        self.btn_scan = QPushButton("Start Scan")
        self.btn_scan.setObjectName("primary")
        self.btn_scan.setMinimumWidth(140)
        self.btn_scan.clicked.connect(self.start_scan)
        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.setObjectName("danger")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self.cancel_scan)
        self.btn_recover = QPushButton("Recover Selected Files")
        self.btn_recover.setObjectName("secondary")
        self.btn_recover.setMinimumWidth(180)
        self.btn_recover.clicked.connect(self.recover_selected)
        btn_row.addWidget(self.btn_scan)
        btn_row.addWidget(self.btn_cancel)
        btn_row.addStretch(1)
        btn_row.addWidget(self.btn_recover)
        s4.addLayout(btn_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setMinimumHeight(26)
        self.progress_label = QLabel(
            "Ready — Quick Scan lists Recycle Bin / real deletes (not Windows icon cache)"
        )
        self.progress_label.setObjectName("subtitle")
        self.progress_label.setWordWrap(True)
        s4.addWidget(self.progress)
        s4.addWidget(self.progress_label)
        shell_l.addWidget(sec4)
        root.addWidget(shell)

        # ---------- Results header + search ----------
        results_head = QHBoxLayout()
        results_head.setSpacing(12)
        table_title = QLabel("RESULTS · Deleted / cache orphans")
        table_title.setObjectName("sectionTitle")
        results_head.addWidget(table_title, 0, Qt.AlignVCenter)
        results_head.addStretch(1)
        search_lab = QLabel("SEARCH")
        search_lab.setObjectName("fieldLabel")
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("searchBar")
        self.search_edit.setPlaceholderText(
            "Filter by name / path / type (does not limit the scan)"
        )
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setMinimumHeight(40)
        self.search_edit.setMinimumWidth(320)
        self.search_edit.setMaximumWidth(480)
        self.search_edit.setToolTip("Type keywords to filter the results table")
        self.search_edit.textChanged.connect(self.apply_filter)
        results_head.addWidget(search_lab, 0, Qt.AlignVCenter)
        results_head.addWidget(self.search_edit, 0)
        root.addLayout(results_head)

        split = QSplitter(Qt.Horizontal)
        split.setMinimumHeight(300)
        split.setChildrenCollapsible(False)
        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setSortingEnabled(False)
        self.table.verticalHeader().setDefaultSectionSize(34)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 40)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        for c in range(2, len(self.COLS)):
            hdr.setSectionResizeMode(c, QHeaderView.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._on_row_double_clicked)
        split.addWidget(self.table)

        preview_wrap = QFrame()
        preview_wrap.setObjectName("card")
        preview_wrap.setMinimumWidth(280)
        preview_wrap.setMaximumWidth(400)
        pv = QVBoxLayout(preview_wrap)
        pv.setContentsMargins(14, 14, 14, 14)
        pv.setSpacing(10)
        pv_lab = QLabel("QUICK PREVIEW")
        pv_lab.setObjectName("sectionTitle")
        self.preview_image = QLabel("Select a photo/video row\nto preview")
        self.preview_image.setAlignment(Qt.AlignCenter)
        self.preview_image.setMinimumHeight(180)
        self.preview_image.setStyleSheet(
            "background:qlineargradient(x1:0,y1:0,x2:0,y2:1,"
            "stop:0 #ffffff, stop:1 #eff6ff);"
            "border:1px solid #bfdbfe; border-radius:12px; color:#64748b;"
            "font-size:13px;"
        )
        self.preview_meta = QLabel("")
        self.preview_meta.setObjectName("subtitle")
        self.preview_meta.setWordWrap(True)
        pv.addWidget(pv_lab)
        pv.addWidget(self.preview_image, 1)
        pv.addWidget(self.preview_meta)
        split.addWidget(preview_wrap)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([820, 320])
        root.addWidget(split, 1)

        self.meta = QLabel("0 files")
        self.meta.setObjectName("subtitle")
        self.meta.setWordWrap(True)
        root.addWidget(self.meta)

        self._adb_timer = QTimer(self)
        self._adb_timer.setInterval(8000)
        self._adb_timer.timeout.connect(self._maybe_refresh_adb)

        if not is_admin():
            self.status_pill.setText("User mode")
            self.progress_label.setText(
                "PC raw-disk scans need Administrator. Mobile ADB works without elevation."
            )

    def current_target(self) -> str:
        return "mobile" if self.radio_mobile.isChecked() else "pc"

    def _on_target_changed(self, _checked: bool = False) -> None:
        mobile = self.radio_mobile.isChecked()
        self.target_stack.setCurrentIndex(1 if mobile else 0)
        self._update_hint()
        self.chk_sync_phone.setEnabled(mobile)
        self.chk_sync_phone.setChecked(mobile)
        self.chk_restore_desktop.setEnabled(not mobile)
        if not mobile:
            self.chk_restore_desktop.setChecked(True)
        if mobile:
            self.adb_status.setText("Preparing ADB...")
            self._adb_timer.start()
            QTimer.singleShot(50, self.refresh_adb_devices)
        else:
            self._adb_timer.stop()
            self._reload_drives()

    def _update_hint(self) -> None:
        if self.current_target() == "mobile":
            serial = str(self.device_combo.currentData() or "")
            prof = None
            if serial:
                try:
                    prof = get_mobile_oem_profile(serial)
                except Exception:
                    prof = None
            self.hint.setText(mobile_oem_hint_text(prof))
            self.radio_quick.setText("Quick (trash + cache)")
            self.radio_just.setText("Just Deleted (7 days)")
            self.radio_just.setEnabled(True)
            self.radio_maximum.setText("Maximum (all brands)")
            self.radio_maximum.setEnabled(True)
            self.radio_deep.setText("Deep (RAW / needs root)")
            self.btn_cloud_check.setEnabled(True)
            self.btn_delete_guard.setEnabled(True)
            self.btn_desktop_guard.setEnabled(False)
            self.name_hint_edit.setEnabled(True)
        else:
            self.hint.setText(
                "[Deleted files] Quick Scan finds Recycle Bin + recent MFT deletes "
                "(photos, videos, documents, archives — all common user files).\n"
                "Shift+Delete Files: deeper MFT extract when files bypassed Recycle Bin "
                "(run as Administrator).\n"
                "Optional: NAME HINT only if you want one keyword boosted; SEARCH filters the list after scan.\n"
                "For 100% before deleting: Desktop Guard, then Shift+Delete."
            )
            self.radio_quick.setText("Quick (all deleted user files)")
            self.radio_just.setText("Shift+Delete Files (all types)")
            self.radio_just.setEnabled(True)
            self.radio_maximum.setText("Maximum Non-Root (mobile only)")
            self.radio_maximum.setEnabled(False)
            if self.radio_maximum.isChecked():
                self.radio_just.setChecked(True)
            self.radio_deep.setText("Deep Scan (RAW carve)")
            self.btn_cloud_check.setEnabled(False)
            self.btn_delete_guard.setEnabled(False)
            self.btn_desktop_guard.setEnabled(True)
            self.name_hint_edit.setEnabled(True)
            self.name_hint_edit.setPlaceholderText(
                "Optional — boost one keyword only. Leave empty to recover ALL deleted user files."
            )

    def show_cloud_checklist(self) -> None:
        """Open Google Photos trash + show local checklist. No password / no bypass."""
        QDesktopServices.openUrl(QUrl(GOOGLE_PHOTOS_TRASH_URL))
        show_sweet_info(
            self,
            "Cloud & Local Checklist (no root)",
            "Google Photos Trash opened. Sign in to every Google account on this device and check Trash "
            "(~60 days for backed-up items, ~30 days otherwise).\n\n"
            "Why old deletes show up but yesterday's delete may not:\n"
            "• Old videos often sit in DCIM/.globalTrash (legacy) or Pictures/Restored (synced by this app)\n"
            "• HyperOS Gallery \"Recently deleted\" is in private app storage — ADB cannot read without root\n"
            "• File-manager deletes become Camera/.trashed-* or .pending-* — this app can recover those immediately\n\n"
            "Check manually:\n"
            "1) Xiaomi Gallery → Recently deleted (restore here first; do not empty)\n"
            "2) Use Delete Guard: click the button, then delete on the phone to capture just-deleted files\n"
            "3) Files by Google → Trash\n"
            "4) Secure / Second space (ADB usually cannot read)\n"
            "5) Google Photos / WeChat / other apps for copies\n\n"
            "This app does not read passwords or bypass account verification.",
        )

    def start_desktop_guard(self) -> None:
        """PC: vault Desktop then watch Shift+Delete for 100% recovery."""
        if self.current_target() != "pc":
            show_sweet_info(self, "Desktop Guard", "Please switch to PC Disk first.")
            return
        if self._worker and self._worker.is_alive():
            QMessageBox.information(self, "Busy", "Scan already running. Cancel it first.")
            return
        show_sweet_info(
            self,
            "Desktop Guard — Shift+Delete 100% (~10 min)",
            "How it works: Shift+Delete bypasses Recycle Bin; afterward 100% cannot be honestly guaranteed (especially SSD+TRIM).\n"
            "This guard hot-backs up Desktop files to the PC first; when you Shift+Delete, "
            "the list shows 100% full copies immediately.\n\n"
            "Steps:\n"
            "1) Click OK and wait for Desktop hot backup to finish\n"
            "2) Shift+Delete the target file on Desktop\n"
            "3) Green rows appear → Recover (check rows to restore to Desktop)\n\n"
            "If already deleted: run Quick Scan as administrator for recent MFT extract (not guaranteed 100%).",
        )
        self._files.clear()
        self._visible.clear()
        self.table.setRowCount(0)
        self.meta.setText("0 files")
        self.progress.setValue(0)
        if self.integrity_combo.currentData() not in (None, "all", "recoverable"):
            self.integrity_combo.blockSignals(True)
            self.integrity_combo.setCurrentIndex(0)
            self.integrity_combo.blockSignals(False)
        self.btn_scan.setEnabled(False)
        self.btn_desktop_guard.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.status_pill.setText("Desktop Guard...")
        self.progress_label.setText("Vaulting Desktop, then watching Shift+Delete...")

        bridge = self._bridge
        drive = self.current_drive()

        def on_progress(pct: int, msg: str) -> None:
            bridge.progress.emit(pct, msg)

        def on_found(item: RecoveredFile) -> None:
            bridge.found.emit(item)

        def on_done(results: List[RecoveredFile], error: Optional[str]) -> None:
            bridge.finished.emit(results, error)

        self._worker = ScanWorker(
            drive,
            "desktop_guard",
            target="pc",
            max_files=200,
            progress_cb=on_progress,
            found_cb=on_found,
            done_cb=on_done,
        )
        self._worker.start()

    def start_hot_vault_guard(self) -> None:
        """Pre-copy recent media, then watch deletes for ~10 minutes."""
        if self.current_target() != "mobile":
            show_sweet_info(self, "Hot Vault", "Please switch to Mobile Phone first.")
            return
        device_id = self._ensure_mobile_device()
        if not device_id:
            return
        if self._worker and self._worker.is_alive():
            show_styled_message(
                self,
                "Busy",
                "Scan already running. Cancel it first.",
                icon=QMessageBox.Icon.Information,
            )
            return
        show_sweet_info(
            self,
            "Hot Vault Just-Deleted Guard (~10 min)",
            "How it works: copy recent camera/screen recordings to PC Hot Vault before you delete.\n"
            "When you delete — recycle bin or permanent — the PC already has a full copy (100% recovery).\n\n"
            "Steps:\n"
            "1) Click OK and wait for hot backup progress (large videos take a moment)\n"
            "2) Delete the target video on the phone right after backup completes\n"
            "3) Green rows appear → Recover\n\n"
            "If already deleted: use scan mode \"Just Deleted (7 days)\" instead "
            "(keep Gallery recycle — do not empty yet).",
        )
        self._files.clear()
        self._visible.clear()
        self.table.setRowCount(0)
        self.meta.setText("0 files")
        self.progress.setValue(0)
        if self.integrity_combo.currentData() not in (None, "all", "recoverable"):
            self.integrity_combo.blockSignals(True)
            self.integrity_combo.setCurrentIndex(0)
            self.integrity_combo.blockSignals(False)
        self.btn_scan.setEnabled(False)
        self.btn_delete_guard.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.status_pill.setText("Hot Vault...")
        self.progress_label.setText("Hot Vault: syncing recent videos, then watching deletes...")

        bridge = self._bridge

        def on_progress(pct: int, msg: str) -> None:
            bridge.progress.emit(pct, msg)

        def on_found(item: RecoveredFile) -> None:
            bridge.found.emit(item)

        def on_done(results: List[RecoveredFile], error: Optional[str]) -> None:
            bridge.finished.emit(results, error)

        self._worker = ScanWorker(
            device_id,
            "hotvault",
            target="mobile",
            device_id=device_id,
            max_files=80,
            progress_cb=on_progress,
            found_cb=on_found,
            done_cb=on_done,
        )
        self._worker.start()

    def start_delete_guard(self) -> None:
        """Legacy alias → Hot Vault Guard."""
        self.start_hot_vault_guard()

    def _reload_drives(self) -> None:
        prev = ""
        try:
            prev = str(self.drive_combo.currentData() or "")
        except Exception:
            prev = ""
        self.drive_combo.clear()
        drives = list_fixed_drives()
        for d in drives:
            letter = d[0].upper()
            self.drive_combo.addItem(format_drive_display_name(letter), letter)
        if not drives:
            self.drive_combo.addItem(format_drive_display_name("C"), "C")
        # Restore previous selection when possible
        if prev:
            idx = self.drive_combo.findData(prev[0].upper())
            if idx >= 0:
                self.drive_combo.setCurrentIndex(idx)
                return
        if self.drive_combo.count() > 0:
            self.drive_combo.setCurrentIndex(0)

    def refresh_adb_devices(self, *, restart_server: bool = False) -> None:
        self.device_combo.clear()
        self.adb_status.setText("Checking local platform-tools (adb)...")
        QApplication.processEvents()
        try:
            if not find_local_adb():
                self.adb_status.setText("Downloading Google Platform Tools (first time)...")
                QApplication.processEvents()
                ensure_local_adb(
                    progress_cb=lambda m: (
                        self.adb_status.setText(str(m)[:120]),
                        QApplication.processEvents(),
                    )
                )
            if restart_server:
                self.adb_status.setText("Restarting ADB server, then listing devices...")
                QApplication.processEvents()
            devices = refresh_adb_devices_robust(restart_server=restart_server)
        except Exception as exc:
            self.adb_status.setText(f"ADB error: {exc}")
            self.device_combo.addItem("(error — click Refresh again)", "")
            return

        ready = [d for d in devices if d.state == "device"]
        unauthorized = [d for d in devices if d.state == "unauthorized"]
        offline = [d for d in devices if d.state not in ("device", "unauthorized")]
        if not devices:
            self.device_combo.addItem("(no devices — enable USB debugging)", "")
            adb = find_local_adb() or "local adb"
            self.adb_status.setText(
                f"ADB OK ({adb}). Plug in USB, enable USB debugging, allow the RSA prompt, then Refresh."
            )
            return
        for d in ready:
            self.device_combo.addItem(d.label, d.serial)
        for d in unauthorized:
            self.device_combo.addItem(
                f"{d.serial} — UNAUTHORIZED (tap Allow on phone)", d.serial
            )
        for d in offline:
            self.device_combo.addItem(f"{d.label} — {d.state} (fix USB mode)", d.serial)
        self.adb_status.setText(
            f"adb devices: {len(ready)} ready, {len(unauthorized)} unauthorized, "
            f"{len(offline)} other. Using: {find_local_adb() or ''}"
        )
        if ready:
            serial = ready[0].serial
            self.device_combo.setCurrentIndex(0)
            try:
                prof = get_mobile_oem_profile(serial)
                self.adb_status.setText(
                    f"{prof.display_brand} {prof.model or ''} · "
                    f"{len(prof.trash_paths)} trash dirs · {find_local_adb() or 'adb'}"
                )
                try:
                    sc = probe_mobile_shell_caps(serial=serial)
                    if sc.legacy:
                        self.adb_status.setText(
                            f"{prof.display_brand} {prof.model or ''} · "
                            f"Legacy Android {sc.release} compatibility mode · "
                            f"{len(prof.trash_paths)} trash dirs"
                        )
                except Exception:
                    pass
            except Exception:
                pass
            try:
                self._ensure_auto_mobile_protection(serial)
            except Exception:
                pass
        elif unauthorized:
            self.adb_status.setText(
                "Phone detected but UNAUTHORIZED — unlock the phone and tap Allow USB debugging."
            )
        self._update_hint()

    def _on_protection_status(self, text: str) -> None:
        """Receive protection status safely on Qt's UI thread."""
        if not text:
            return
        self.adb_status.setText(text)
        if "active" in text.lower():
            self.status_pill.setText("Protected")

    def _ensure_auto_mobile_protection(self, serial: str) -> None:
        """
        Continuously vault readable media while this app and ADB are connected.

        Android 5 can permanently remove shared-storage bytes on delete, so a
        non-root guarantee requires a full copy before deletion. The first pass
        creates a baseline; later passes copy only new/changed files.
        """
        serial = (serial or "").strip()
        if not serial:
            return
        if (
            self._auto_protect_thread
            and self._auto_protect_thread.is_alive()
            and self._auto_protect_serial == serial
        ):
            return

        self._auto_protect_stop.set()
        self._auto_protect_stop = threading.Event()
        stop_event = self._auto_protect_stop
        self._auto_protect_serial = serial
        bridge = self._bridge

        def _protect_loop() -> None:
            client = AdbClient()
            first = True
            active_serial = serial
            bridge.protection_status.emit(
                "Automatic protection: building full phone-media baseline…"
            )
            while not stop_event.is_set():
                try:
                    devices = list_adb_devices()
                    ready = [d.serial for d in devices if d.state == "device"]
                    if active_serial not in ready:
                        if ready:
                            active_serial = ready[0]
                            self._auto_protect_serial = active_serial
                            first = True
                            bridge.protection_status.emit(
                                "Automatic protection switched to USB phone {}".format(
                                    active_serial
                                )
                            )
                        else:
                            bridge.protection_status.emit(
                                "Automatic protection paused — reconnect/unlock phone"
                            )
                            stop_event.wait(5.0)
                            continue

                    # Always protect live Camera/Screenshots/Download first —
                    # even during a foreground scan — so just-shot photos are
                    # copied before Gallery wipe. Faster loop = higher catch rate.
                    cam_prot = protect_live_camera_now(
                        active_serial,
                        client=client,
                        max_files=160 if first else 100,
                        max_bytes_each=2 * 1024 * 1024 * 1024,
                    )

                    worker = self._worker
                    scanning = bool(worker and worker.is_alive())
                    if scanning:
                        bridge.protection_status.emit(
                            "Protecting media during scan — "
                            f"{cam_prot.get('seen', 0)} live, "
                            f"+{cam_prot.get('vaulted', 0)} vault, "
                            f"+{cam_prot.get('shadowed', 0)} shadow"
                        )
                        stop_event.wait(0.8)
                        first = False
                        continue

                    vaulted = sync_hot_vault_once(
                        active_serial,
                        client=client,
                        minutes=10 * 365 * 24 * 60,
                        max_files=600 if first else 120,
                        max_bytes_each=2 * 1024 * 1024 * 1024,
                        camera_priority=True,
                    )
                    shadowed = sync_phone_shadow_once(
                        active_serial,
                        client=client,
                        minutes=10 * 365 * 24 * 60,
                        max_files=160 if first else 80,
                        max_bytes_each=500 * 1024 * 1024,
                    )
                    bridge.protection_status.emit(
                        "Automatic protection active — "
                        f"media {cam_prot.get('seen', 0)} live, "
                        f"+{cam_prot.get('vaulted', 0)} vault, "
                        f"+{cam_prot.get('shadowed', 0)} shadow; "
                        f"full {len(vaulted)}/{shadowed}"
                    )
                    first = False
                    # ~0.8s window between protect passes
                    stop_event.wait(0.8)
                except Exception as exc:
                    bridge.protection_status.emit(
                        "Automatic protection retrying: {}".format(str(exc)[:80])
                    )
                    stop_event.wait(5.0)

        self._auto_protect_thread = threading.Thread(
            target=_protect_loop,
            name="WiseDataAutoMobileProtection",
            daemon=True,
        )
        self._auto_protect_thread.start()

    def _ensure_mobile_device(self) -> str:
        """
        Bind to the phone currently connected over USB (ADB state=device).
        Refresh/restart ADB if needed. Shows a dialog when none is available.
        """
        def _ready() -> list:
            try:
                return [d for d in list_adb_devices() if d.state == "device"]
            except Exception:
                return []

        ready = _ready()
        selected = self.current_device_id()

        # Prefer the currently selected serial only if it is USB-ready right now.
        if selected and any(d.serial == selected for d in ready):
            try:
                self._ensure_auto_mobile_protection(selected)
            except Exception:
                pass
            return selected

        if not ready:
            self.adb_status.setText("No phone selected — refreshing ADB...")
            QApplication.processEvents()
            self.refresh_adb_devices(restart_server=True)
            ready = _ready()
            selected = self.current_device_id()
            if selected and any(d.serial == selected for d in ready):
                try:
                    self._ensure_auto_mobile_protection(selected)
                except Exception:
                    pass
                return selected

        if ready:
            # USB rule: scan whichever phone is currently connected/authorized.
            serial = ready[0].serial
            idx = self.device_combo.findData(serial)
            if idx >= 0:
                self.device_combo.setCurrentIndex(idx)
            else:
                self.refresh_adb_devices(restart_server=False)
                idx = self.device_combo.findData(serial)
                if idx >= 0:
                    self.device_combo.setCurrentIndex(idx)
            try:
                self._ensure_auto_mobile_protection(serial)
            except Exception:
                pass
            self.adb_status.setText(
                "USB phone ready: {} — scanning this device only".format(serial)
            )
            return serial

        try:
            devices = list_adb_devices()
        except Exception:
            devices = []
        unauthorized = [d for d in devices if d.state == "unauthorized"]

        if unauthorized:
            show_styled_message(
                self,
                "Phone Unauthorized",
                "A phone is connected, but USB debugging is not authorized yet.\n\n"
                "1) Unlock the phone\n"
                "2) When the RSA / Allow USB debugging prompt appears, tap Allow\n"
                "3) Check \"Always allow from this computer\" if shown\n"
                "4) Click Refresh adb devices, then Start Scan again\n\n"
                "If no prompt appears: revoke USB debugging authorizations in Developer options, "
                "unplug/replug the cable, and try again.",
                icon=QMessageBox.Icon.Warning,
            )
            return ""

        show_styled_message(
            self,
            "No Phone Connected",
            "Mobile scan needs a phone connected over USB with ADB.\n\n"
            "Checklist:\n"
            "1) Enable Developer options → USB debugging ON\n"
            "2) Connect the phone with a data USB cable (not charge-only)\n"
            "3) Set USB mode to File transfer / MTP (not Charge only)\n"
            "4) Unlock the phone and allow the USB debugging prompt\n"
            "5) Click Refresh adb devices — the dropdown must show your phone\n"
            "6) Then click Start Scan\n\n"
            "If you meant to scan the PC disk instead, switch back to "
            "\"PC Disk (local NTFS)\" and Start Scan.",
            icon=QMessageBox.Icon.Information,
        )
        return ""

    def _maybe_refresh_adb(self) -> None:
        if self.current_target() == "mobile" and not (self._worker and self._worker.is_alive()):
            current = self.device_combo.currentData()
            self.refresh_adb_devices()
            if current:
                idx = self.device_combo.findData(current)
                if idx >= 0:
                    self.device_combo.setCurrentIndex(idx)

    def current_drive(self) -> str:
        data = self.drive_combo.currentData()
        if data:
            return str(data)
        text = self.drive_combo.currentText().strip()
        return text[:2] if len(text) >= 2 else "E:"

    def current_device_id(self) -> str:
        data = self.device_combo.currentData()
        return str(data) if data else ""

    def current_mode(self) -> str:
        if self.radio_just.isChecked():
            return "just"
        if self.radio_maximum.isChecked():
            return "maximum"
        return "quick" if self.radio_quick.isChecked() else "deep"

    def _filter_mode(self) -> str:
        idx = self.filter_combo.currentIndex()
        if 0 <= idx < len(self._RESULT_FILTER_MODES):
            return self._RESULT_FILTER_MODES[idx]
        data = self.filter_combo.currentData()
        return str(data) if data else "all"

    def _integrity_filter(self) -> str:
        idx = self.integrity_combo.currentIndex()
        if 0 <= idx < len(self._INTEGRITY_FILTER_MODES):
            return self._INTEGRITY_FILTER_MODES[idx]
        data = self.integrity_combo.currentData()
        return str(data) if data else "all"

    def _search_query(self) -> str:
        return (self.search_edit.text() or "").strip().lower()

    def _matches_search(self, item: RecoveredFile) -> bool:
        query = self._search_query()
        if not query:
            return True
        haystack = " ".join(
            filter(
                None,
                [
                    item.file_name or "",
                    item.extension or "",
                    item.original_path or "",
                    item.meta_label or "",
                    item.signature or "",
                    item.integrity_label or "",
                    item.source_volume or "",
                    item.mime_type or "",
                    format_bytes(item.size_bytes or 0),
                ],
            )
        ).lower()
        # Space-separated tokens: all must match (e.g. "jpg snow")
        tokens = [t for t in query.split() if t]
        if not tokens:
            return True
        return all(tok in haystack for tok in tokens)

    def _passes_filter(self, item: RecoveredFile) -> bool:
        if not self._matches_search(item):
            return False
        mode = self._filter_mode()
        if mode != "all":
            ext = (item.extension or "").lower().lstrip(".")
            is_img = ext in IMAGE_EXTS or (item.mime_type or "").startswith("image/")
            is_media = is_img or ext in MEDIA_EXTS
            if mode == "images" and not is_img:
                return False
            if mode == "media" and not is_media:
                return False

        tier = normalize_integrity_tier(item.integrity)
        want = self._integrity_filter()
        if want == "all":
            return True
        if want == "recoverable":
            return tier in (INTEGRITY_EXCELLENT, INTEGRITY_PARTIAL)
        return tier == want

    def _integrity_brushes(self, item: RecoveredFile):
        tier = normalize_integrity_tier(item.integrity)
        rgb = INTEGRITY_COLORS.get(tier, INTEGRITY_COLORS.get("unknown", (160, 170, 180)))
        tint = INTEGRITY_ROW_TINTS.get(tier, INTEGRITY_ROW_TINTS.get("unknown", (20, 26, 32)))
        badge_bg = INTEGRITY_BADGE_BG.get(tier, INTEGRITY_BADGE_BG.get("unknown", (32, 38, 44)))
        return (
            tier,
            QBrush(QColor(*rgb)),          # integrity accent foreground
            QBrush(QColor(*tint)),         # row background tint
            QBrush(QColor(15, 39, 68)),    # default body text (light theme)
            QBrush(QColor(*badge_bg)),     # integrity badge background
        )

    def _format_size_cell(self, item: RecoveredFile) -> str:
        """File size plus pixel size so 135x135 thumbs are obvious vs full photos."""
        size_txt = format_bytes(item.size_bytes or 0)
        w = int(item.width or 0)
        h = int(item.height or 0)
        if w > 0 and h > 0:
            return f"{size_txt} · {w}x{h}"
        return size_txt

    def _is_windows_icon_junk(self, item: RecoveredFile) -> bool:
        """True only for tiny Windows NotifyIcon / IconCache style junk."""
        name = (item.file_name or "").lower()
        path = (item.original_path or item.local_cache_path or "").lower()
        junk_names = (
            "notifyicon",
            "iconcache",
            "thumbcache",
            "explorerframe",
            "imageres",
            "shell32",
            "pnidui",
            "actioncenter",
        )
        if any(j in name for j in junk_names) or any(j in path for j in junk_names):
            return True
        # Extremely small image payloads that are never user photos
        size = int(item.size_bytes or 0)
        edge = max(int(item.width or 0), int(item.height or 0))
        ext = (item.extension or "").lower()
        if ext in ("ico",) and size > 0 and size <= 64 * 1024:
            return True
        if ext in ("jpg", "jpeg", "png", "bmp", "gif", "webp") and size > 0 and size <= 2048:
            if edge > 0 and edge <= 96:
                return True
            if edge <= 0 and size <= 1024:
                return True
        return False

    def _is_thumbnail_only(self, item: RecoveredFile) -> bool:
        """
        True ONLY for real gallery thumbs / Windows icon cache.
        Yellow/red integrity alone must NEVER count as thumbnail — those are still recoverable.
        """
        meta = (item.meta_label or "").lower()
        sig = (item.signature or "").lower()
        name = (item.file_name or "").lower()
        path = (item.original_path or "").lower().replace("\\", "/")
        w = int(item.width or 0)
        h = int(item.height or 0)
        edge = max(w, h)
        size = int(item.size_bytes or 0)

        # Soft-deleted / recycle / vault originals are never "thumbnail only"
        if (
            name.startswith(".trashed")
            or name.startswith(".pending")
            or sig in ("mobile_trash", "mobile_video_orphan", "hot_vault", "phone_shadow", "recycle_bin", "mft")
            or "just deleted" in meta
            or "mediastore" in meta
            or "hot vault" in meta
            or "phone shadow" in meta
            or "recycle" in meta
            or any(
                m in path
                for m in (
                    "/trash",
                    "globaltrash",
                    "vivogallery/trash",
                    "/.trashed",
                    "$recycle.bin",
                )
            )
        ):
            return False

        # Scan head-sample of a full original is NOT a thumbnail
        if "full on recover" in meta or "scan sample" in meta:
            return False

        # Real user-sized payloads are never blocked as thumbs
        if size >= 20 * 1024:
            if edge <= 0 or edge >= 600:
                return False

        if self._is_windows_icon_junk(item):
            return True

        # Explicit tiny gallery cache only
        if "imgcache" in meta or "imgcache" in path or "screennail" in path:
            return True
        if "/.thumbnails/" in path or "/thumbnails/" in path:
            return True
        if "gallery thumbnail" in meta or "thumbnail only" in meta:
            if edge > 0 and edge <= 400:
                return True
        if sig == "media_cache" and (edge > 0 and edge <= 400 or size > 0 and size <= 64 * 1024):
            return True
        if edge > 0 and edge <= 128 and (item.extension or "").lower() in (
            "jpg", "jpeg", "png", "webp", "gif", "bmp", "ico"
        ):
            return True
        if size > 0 and size <= 1536 and (item.extension or "").lower() in (
            "jpg", "jpeg", "png", "webp", "gif", "bmp", "ico"
        ):
            return True
        return False

    def _demote_thumbnail_integrity(self, item: RecoveredFile) -> None:
        """Do not advertise 48x48 cache icons as 100% original recoveries."""
        if not self._is_thumbnail_only(item):
            return
        if normalize_integrity_tier(item.integrity) == INTEGRITY_EXCELLENT or int(
            item.integrity_score or 0
        ) >= 90:
            item.integrity = INTEGRITY_PARTIAL
            item.integrity_label = "Thumbnail Only (not original)"
            item.integrity_score = 50
            item.integrity_reason = (
                "Small preview/icon cache — bytes are intact but not the original full-size file."
            )
            if item.meta_label and "thumbnail" not in item.meta_label.lower():
                item.meta_label = (item.meta_label + ", ") if item.meta_label else ""
                item.meta_label += "thumbnail/cache"

    def _format_event_time(self, item: RecoveredFile) -> str:
        """Precise YYYY-MM-DD HH:MM:SS for Time Deleted / Created column."""
        stamp, _epoch, kind = item.primary_timestamp()
        if not stamp:
            # Legacy fallbacks
            raw = item.taken_at
            if isinstance(raw, datetime):
                stamp = raw.strftime("%Y-%m-%d %H:%M:%S")
                kind = "taken"
            elif isinstance(raw, str) and raw.strip():
                stamp = raw.strip()
                kind = item.event_kind or "taken"
            elif item.taken_at_epoch and item.taken_at_epoch > 0:
                try:
                    stamp = datetime.fromtimestamp(item.taken_at_epoch).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    kind = "taken"
                except (OSError, OverflowError, ValueError):
                    stamp = ""
        if not stamp:
            return "-"
        kind = (kind or "").lower()
        if kind == "taken":
            return f"{stamp}  [Taken]"
        if kind == "pending":
            return f"{stamp}  [Pending/Orphan]"
        if kind == "discovered":
            return f"{stamp}  [Discovered]"
        if kind == "deleted" or kind == "trashed":
            return f"{stamp}  [Deleted]"
        if kind == "created":
            return f"{stamp}  [Created]"
        if kind == "modified":
            return f"{stamp}  [Cached/Modified]"
        if item.is_just_deleted and kind not in ("taken", "pending"):
            return f"{stamp}  [Deleted]"
        return stamp

    def _format_taken(self, item: RecoveredFile) -> str:
        return self._format_event_time(item)

    def _recovery_start_dir(self) -> str:
        if self._output_dir and os.path.isdir(self._output_dir):
            return self._output_dir
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
        if os.path.isdir(desktop):
            return desktop
        docs = os.path.join(os.path.expanduser("~"), "Documents")
        if os.path.isdir(docs):
            return docs
        return os.path.expanduser("~")

    def _set_output_dir(self, path: str) -> None:
        path = os.path.normpath(path.strip())
        if not path:
            return
        self._output_dir = path
        self.output_path_edit.setText(path)
        self.progress_label.setText(f"Recovery folder: {path}")

    def pick_output(self) -> None:
        start = self._recovery_start_dir()
        path = QFileDialog.getExistingDirectory(
            self,
            "Choose Recovery Destination Folder",
            start,
            QFileDialog.ShowDirsOnly | QFileDialog.DontResolveSymlinks,
        )
        if path:
            self._set_output_dir(path)

    def _ensure_output_dir(self, *, prompt_if_missing: bool = True) -> Optional[str]:
        if self._output_dir and os.path.isdir(self._output_dir):
            return self._output_dir
        if not prompt_if_missing:
            return None
        start = self._recovery_start_dir()
        path = QFileDialog.getExistingDirectory(
            self,
            "Choose Recovery Destination Folder",
            start,
            QFileDialog.ShowDirsOnly | QFileDialog.DontResolveSymlinks,
        )
        if not path:
            show_styled_message(
                self,
                "Recovery Folder Required",
                "Please choose a folder on your PC where recovered files should be saved.\n"
                "Files are never written back to the source disk automatically.",
                icon=QMessageBox.Icon.Information,
            )
            return None
        self._set_output_dir(path)
        return self._output_dir

    def start_scan(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        target = self.current_target()
        mode = self.current_mode()
        drive = self.current_drive()
        device_id = ""

        if target == "pc":
            if not is_admin():
                QMessageBox.warning(
                    self,
                    "Access Denied",
                    "PC raw disk scan requires Administrator.\n"
                    "Right-click run_app.bat -> Run as administrator,\n"
                    "or use Mobile mode without elevation.",
                )
                return
        else:
            device_id = self._ensure_mobile_device()
            if not device_id:
                return
            drive = device_id
            # No blocking "Notice" dialogs before scan — start immediately.
            if mode == "deep":
                try:
                    rooted = is_mobile_device_rooted(device_id)
                except Exception:
                    rooted = False
                if not rooted:
                    self.progress_label.setText(
                        "Mobile Deep Scan (non-root) — trash/cache only; raw blocks usually encrypted."
                    )
            elif mode == "just":
                self.progress_label.setText(
                    "Just Deleted (~7 days) — MediaStore recycle + .trashed/.pending + OEM trash…"
                )
            elif mode == "maximum":
                self.progress_label.setText(
                    "Maximum non-root — trash, copies, and gallery remnants…"
                )
            else:
                self.progress_label.setText(
                    "Quick Scan — MediaStore + recycle + hidden photo/video orphans…"
                )

        self._files.clear()
        self._visible.clear()
        self.table.setRowCount(0)
        self.meta.setText("0 files")
        self.progress.setValue(0)
        # Clear SEARCH so a leftover "222" does not hide all photos after scan
        self.search_edit.blockSignals(True)
        self.search_edit.clear()
        self.search_edit.blockSignals(False)
        # Avoid empty table after a successful scan: Green hits are hidden when
        # the integrity combo is left on Yellow-only from a previous filter.
        if self.integrity_combo.currentData() not in (None, "all", "recoverable"):
            self.integrity_combo.blockSignals(True)
            self.integrity_combo.setCurrentIndex(0)  # All integrity levels
            self.integrity_combo.blockSignals(False)
        self.filter_combo.blockSignals(True)
        self.filter_combo.setCurrentIndex(0)  # All files
        self.filter_combo.blockSignals(False)
        self.btn_scan.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.status_pill.setText("Scanning...")
        self.progress_label.setText(
            f"Starting {target.upper()} | mode={mode.upper()} "
            + ("(RAW carve engine)" if mode == "deep" else "(index / trash / cache)")
        )

        bridge = self._bridge

        def on_progress(pct: int, msg: str) -> None:
            bridge.progress.emit(pct, msg)

        def on_found(item: RecoveredFile) -> None:
            bridge.found.emit(item)

        def on_done(results: List[RecoveredFile], error: Optional[str]) -> None:
            bridge.finished.emit(results, error)

        self._worker = ScanWorker(
            drive,
            mode,  # explicit "quick" | "maximum" | "deep"
            target=target,
            device_id=device_id,
            max_files=5000 if target == "pc" else (2000 if mode in ("maximum", "just") else 1500),
            max_read_bytes=2 * 1024 * 1024 * 1024,
            progress_cb=on_progress,
            found_cb=on_found,
            done_cb=on_done,
            # Only explicit NAME HINT boosts a keyword. SEARCH is post-scan filter only
            # so typing a keyword to browse does not narrow what the scanner recovers.
            name_hint=self.name_hint_edit.text().strip(),
        )
        self._worker.start()

    def cancel_scan(self) -> None:
        if self._worker:
            self._worker.cancel()
            self.progress_label.setText("Cancel requested...")

    def _on_progress(self, pct: int, msg: str) -> None:
        self.progress.setValue(max(0, min(100, pct)))
        # Avoid the misleading "3 / 5000" style when done/total are find counts.
        if "/ 100" in msg or msg.startswith("Scanning... ") and " / " in msg:
            try:
                left, right = msg.split("Scanning... ", 1)[1].split(" / ", 1)
                done_i, total_i = int(left.strip()), int(right.strip().split()[0])
                if total_i == 100 or (total_i > 0 and done_i <= 100 and total_i <= 100):
                    self.progress_label.setText(f"Scanning... {pct}%")
                    return
            except Exception:
                pass
        self.progress_label.setText(msg if msg else f"Scanning... {pct}%")

    def _on_found(self, item: object) -> None:
        if not isinstance(item, RecoveredFile):
            return
        key = (item.checksum, item.disk_offset, item.original_path, item.file_name)
        for existing in self._files:
            if (
                existing.checksum,
                existing.disk_offset,
                existing.original_path,
                existing.file_name,
            ) == key:
                return
        self._files.append(item)
        self._demote_thumbnail_integrity(item)
        # Raw Deep hits must float to row #1 immediately while the full-drive
        # stream continues in the background.
        is_raw = (item.signature or "").startswith("raw_") or (
            "Raw Discovered" in (item.meta_label or "")
            or "Hybrid Raw Candidate" in (item.meta_label or "")
        )
        if is_raw:
            self._files = sort_recovered_by_timeline(self._files)
            self.apply_filter()
            return
        # Non-raw results can append cheaply; full rebuild happens on finish.
        if self._passes_filter(item):
            self._visible.append(item)
            try:
                self._append_row(item)
            except Exception:
                traceback.print_exc()
            total = sum(f.size_bytes for f in self._visible)
            self.meta.setText(
                f"Showing {len(self._visible)} / {len(self._files)} · {format_bytes(total)}"
            )

    def _clear_preview(self) -> None:
        self.preview_image.setPixmap(QPixmap())
        self.preview_image.setText("Select a photo/video row\nto preview")
        self.preview_meta.setText("")

    def _append_row(self, item: RecoveredFile) -> None:
        if not item.integrity_label or item.integrity in ("", "unknown", "complete", "metadata_only"):
            assess_recovery_integrity(item)

        r = self.table.rowCount()
        self.table.insertRow(r)
        self.table.setRowHeight(r, 32)

        tier, badge_fg, row_bg, default_fg, badge_bg = self._integrity_brushes(item)
        name_fg = badge_fg
        is_raw = (item.signature or "").startswith("raw_") or (
            "Raw Discovered" in (item.meta_label or "")
        )
        raw_fg = QBrush(QColor(4, 120, 87))
        raw_bg = QBrush(QColor(236, 253, 245))

        check = QTableWidgetItem()
        check.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled | Qt.ItemIsSelectable)
        # Absolute user control: always start UNCHECKED (blank)
        check.setCheckState(Qt.CheckState.Unchecked)
        check.setBackground(raw_bg if is_raw else row_bg)
        check.setForeground(default_fg)
        self.table.setItem(r, 0, check)

        source = item.original_path or item.source_volume or ""
        if len(source) > 48:
            source = "..." + source[-47:]
        display_name = item.file_name or "(unnamed)"
        # Honest tags — do NOT stamp system junk as "Just Deleted"
        tag = ""
        sig = (item.signature or "").lower()
        meta = (item.meta_label or "")
        if is_raw:
            tag = "[Raw Carve]"
        elif sig == "recycle_bin" or "Recycle Bin" in meta:
            tag = "[Recycle Bin]"
        elif sig == "hot_vault" or "Hot Vault" in meta:
            tag = "[Hot Vault]"
        elif item.is_just_deleted and sig == "mft":
            tag = "[Just Deleted MFT]"
        elif item.is_just_deleted:
            tag = "[Just Deleted]"
        elif sig == "mft":
            tag = "[Deleted MFT]"
        elif sig == "temp_recent":
            tag = "[Temp]"
        if tag and tag not in display_name:
            display_name = f"{tag} {display_name}"
        # Neon integrity dot beside the name
        display_name = f"●  {display_name}"

        integrity_text = item.integrity_label or INTEGRITY_LABELS.get(
            tier, INTEGRITY_LABELS[INTEGRITY_PARTIAL]
        )
        meta_text = item.meta_label or "-"
        if is_raw and "💎 Raw Discovered" not in meta_text:
            meta_text = "💎 Raw Discovered" if meta_text in ("-", "") else f"💎 Raw Discovered · {meta_text}"

        values = [
            display_name,
            self._format_event_time(item),
            item.extension or "-",
            self._format_size_cell(item),
            meta_text,
            item.signature or "-",
            integrity_text,
            f"{item.source_kind or 'pc'}:{source}" if source else (item.source_kind or "pc"),
        ]
        for c, val in enumerate(values, start=1):
            cell = QTableWidgetItem(str(val) if val is not None else "-")
            cell.setFlags(cell.flags() & ~Qt.ItemIsEditable)
            cell.setBackground(raw_bg if is_raw else row_bg)
            if c == 1:
                cell.setForeground(raw_fg if is_raw else name_fg)
            elif c == 2:
                # Time column — high-contrast dark text on light rows
                cell.setForeground(QBrush(QColor(15, 39, 68)))
            elif c == 5 and is_raw:
                cell.setForeground(raw_fg)
                cell.setBackground(raw_bg)
                cell.setToolTip("Carved from raw storage blocks (Deep Scan)")
            elif c == 7:
                # Neon integrity badge
                cell.setForeground(badge_fg)
                cell.setBackground(badge_bg)
                tip = item.integrity_reason or integrity_text
                tip = f"{integrity_text}\nScore: {item.integrity_score}%\n{tip}"
                cell.setToolTip(tip)
            else:
                cell.setForeground(default_fg)
            tip_extra = item.original_path or ""
            stamp = self._format_event_time(item)
            if stamp and stamp != "-":
                tip_extra = (tip_extra + "\n" if tip_extra else "") + f"Time: {stamp}"
            if item.created_at:
                tip_extra = (tip_extra + "\n" if tip_extra else "") + f"Created: {item.created_at}"
            if item.deleted_at:
                tip_extra = (tip_extra + "\n" if tip_extra else "") + f"Deleted: {item.deleted_at}"
            if is_raw:
                tip_extra = (tip_extra + "\n" if tip_extra else "") + "💎 Raw Discovered (Deep Scan block carve)"
            if tip_extra and c == 7:
                pass  # integrity tip already set
            elif tip_extra and c == 5 and is_raw:
                cell.setToolTip(tip_extra)
            elif tip_extra and c != 7:
                cell.setToolTip(tip_extra)
            self.table.setItem(r, c, cell)

    def _reset_result_filters(self, *, clear_search: bool = False) -> None:
        if clear_search:
            self.search_edit.blockSignals(True)
            self.search_edit.clear()
            self.search_edit.blockSignals(False)
        self.filter_combo.blockSignals(True)
        self.filter_combo.setCurrentIndex(0)
        self.filter_combo.blockSignals(False)
        self.integrity_combo.blockSignals(True)
        self.integrity_combo.setCurrentIndex(0)
        self.integrity_combo.blockSignals(False)

    def _integrity_counts(self, items: List) -> tuple:
        n_ok = sum(
            1
            for f in items
            if normalize_integrity_tier(f.integrity) == INTEGRITY_EXCELLENT
        )
        n_part = sum(
            1
            for f in items
            if normalize_integrity_tier(f.integrity) == INTEGRITY_PARTIAL
        )
        n_bad = sum(
            1
            for f in items
            if normalize_integrity_tier(f.integrity) == INTEGRITY_UNRECOVERABLE
        )
        return n_ok, n_part, n_bad

    def _update_results_meta(self) -> None:
        total = sum(f.size_bytes for f in self._visible)
        just = sum(1 for f in self._visible if f.is_just_deleted)
        # Counts from FULL scan results (not only the filtered view) so
        # "Red only" never looks like "scan found zero green".
        n_ok, n_part, n_bad = self._integrity_counts(self._files)
        v_ok, v_part, v_bad = self._integrity_counts(self._visible)
        want = self._integrity_filter()
        filter_note = ""
        if want not in ("", "all", None):
            filter_note = f" · filter showing {len(self._visible)}/{len(self._files)}"
            if n_ok > 0 and v_ok == 0 and want == INTEGRITY_UNRECOVERABLE:
                filter_note += f" — {n_ok} GREEN hidden (switch FILTER to All)"
            elif (n_ok + n_part) > 0 and (v_ok + v_part) == 0:
                filter_note += " — recoverable rows hidden by FILTER"
        search_note = ""
        if self._search_query():
            search_note = f" · search: {len(self._visible)}/{len(self._files)} match"
        self.meta.setText(
            f"Showing {len(self._visible)} deleted/orphan(s) · {format_bytes(total)}"
            + f" · Green {n_ok} · Yellow {n_part} · Red {n_bad} (whole scan)"
            + (f" · Just Deleted: {just}" if just else "")
            + filter_note
            + search_note
            + " · (active files excluded)"
        )

    def _render_visible_table(self) -> None:
        self.table.setRowCount(0)
        for item in self._visible:
            try:
                self._append_row(item)
            except Exception:
                traceback.print_exc()
        self._update_results_meta()
        self._clear_preview()

    def apply_filter(self) -> None:
        try:
            ordered = sort_recovered_by_timeline(
                [f for f in self._files if self._passes_filter(f)]
            )
            self._visible = ordered
            self._render_visible_table()
            self._update_results_meta()
            q = self._search_query()
            want = self._integrity_filter()
            n_ok, n_part, _n_bad = self._integrity_counts(self._files)
            if q and self._files and not self._visible:
                self.progress_label.setText(
                    f"Search «{q}» matched 0 / {len(self._files)} — try another keyword or clear SEARCH."
                )
            elif want == INTEGRITY_UNRECOVERABLE and n_ok > 0:
                self.progress_label.setText(
                    f"FILTER is Red-only — hiding {n_ok} green + {n_part} yellow. "
                    "Set FILTER BY INTEGRITY → All integrity levels."
                )
            elif q:
                self.progress_label.setText(
                    f"Search «{q}» · {len(self._visible)} / {len(self._files)} match"
                )
        except Exception as exc:
            traceback.print_exc()
            self.progress_label.setText(f"Table update error: {exc}")

    def _on_finished(self, results: object, error: object) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_delete_guard.setEnabled(self.current_target() == "mobile")
        self.btn_desktop_guard.setEnabled(self.current_target() == "pc")
        self.btn_cancel.setEnabled(False)
        if error:
            self.status_pill.setText("Failed")
            self.progress_label.setText(str(error))
            QMessageBox.critical(self, "Scan Failed", str(error))
            return
        try:
            if isinstance(results, list):
                merged: List[RecoveredFile] = list(results)
                seen = {
                    (r.checksum, r.disk_offset, r.original_path, r.file_name)
                    for r in merged
                }
                for existing in self._files:
                    key = (
                        existing.checksum,
                        existing.disk_offset,
                        existing.original_path,
                        existing.file_name,
                    )
                    if key not in seen:
                        merged.append(existing)
                        seen.add(key)
                self._files = sort_recovered_by_timeline(merged)
                for f in self._files:
                    self._demote_thumbnail_integrity(f)
            # Always show All integrity after a scan — "Red only" made users think
            # green/yellow were never found (they were only filtered out).
            self._reset_result_filters(clear_search=False)
            self.apply_filter()
            # If type/integrity filters hid everything, relax those — but NEVER
            # wipe the user's search text (that made search look "gone").
            if self._files and not self._visible:
                had_search = bool(self._search_query())
                self._reset_result_filters(clear_search=False)
                self.apply_filter()
                if self._files and not self._visible and had_search:
                    self._update_results_meta()
                    self.progress_label.setText(
                        f"Search matched 0 / {len(self._files)} — clear the SEARCH box to see all."
                    )
                elif self._files and not self._visible:
                    self._visible = sort_recovered_by_timeline(list(self._files))
                    self._render_visible_table()
                    self.progress_label.setText(
                        f"Filters hid results — showing all {len(self._files)} item(s)."
                    )
            self.status_pill.setText("Completed")
            photos = sum(
                1
                for f in self._files
                if (f.extension or "").lower() in IMAGE_EXTS
                or (f.mime_type or "").startswith("image/")
            )
            just = sum(1 for f in self._files if f.is_just_deleted)
            n_ok = sum(
                1
                for f in self._files
                if normalize_integrity_tier(f.integrity) == INTEGRITY_EXCELLENT
            )
            self.progress.setValue(100)
            mode = self.current_mode()
            n_raw = sum(
                1
                for f in self._files
                if (f.signature or "").startswith("raw_")
                or "Raw Discovered" in (f.meta_label or "")
            )
            mode_note = (
                f"DEEP raw carve — {n_raw} Raw Discovered"
                if mode == "deep"
                else (
                    "MAXIMUM non-root shared-storage"
                    if mode == "maximum"
                    else (
                        "Just Deleted (~7 days recycle)"
                        if mode == "just"
                        else "QUICK index/trash/cache"
                    )
                )
            )
            self.progress_label.setText(
                f"{mode_note} complete — {len(self._files)} orphan(s)"
                f" ({photos} images"
                + (f", {just} just-deleted" if just else "")
                + f", {n_ok} fully recoverable)."
            )
            # No blocking Notice dialogs after scan (empty or partial).
            # Status line above already summarizes counts.
        except Exception as exc:
            traceback.print_exc()
            self.status_pill.setText("Error")
            self.progress_label.setText(f"Finished with UI error: {exc}")
            QMessageBox.warning(
                self,
                "Display Error",
                f"Scan found results but the table failed to render:\n{exc}",
            )

    def _selected_visible_item(self) -> Optional[RecoveredFile]:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        r = rows[0].row()
        if 0 <= r < len(self._visible):
            return self._visible[r]
        return None

    def _on_selection_changed(self) -> None:
        """Mirror row selection -> checkbox state, then refresh preview."""
        self._sync_checkboxes_from_selection()
        item = self._selected_visible_item()
        if not item:
            self._clear_preview()
            return
        self._show_preview(item)

    def _on_row_double_clicked(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._visible):
            self._show_preview(self._visible[row], large=True)

    def _sync_checkboxes_from_selection(self) -> None:
        """
        Selection-linked checkboxes:
        - Currently selected rows (click / Ctrl / Shift / drag) become CHECKED
        - Rows not in the current selection become UNCHECKED
        """
        if self._syncing_checks:
            return
        self._syncing_checks = True
        try:
            selected_rows = {
                idx.row() for idx in self.table.selectionModel().selectedRows()
            }
            for row in range(self.table.rowCount()):
                cell = self.table.item(row, 0)
                if cell is None:
                    continue
                want = (
                    Qt.CheckState.Checked
                    if row in selected_rows
                    else Qt.CheckState.Unchecked
                )
                if cell.checkState() != want:
                    cell.setCheckState(want)
        finally:
            self._syncing_checks = False

    def _video_format_label(self, item: RecoveredFile) -> str:
        ext = (item.extension or "").upper().lstrip(".")
        mime = (item.mime_type or "").lower()
        if ext:
            return ext
        if "quicktime" in mime:
            return "MOV"
        if "matroska" in mime:
            return "MKV"
        if "webm" in mime:
            return "WEBM"
        if "avi" in mime:
            return "AVI"
        if "mp4" in mime:
            return "MP4"
        return "VIDEO"

    def _make_video_icon(self, item: RecoveredFile, large: bool = False) -> QPixmap:
        """Draw a clean 'Video File' placeholder icon for the preview pane."""
        w, h = (280, 200) if large else (220, 160)
        pix = QPixmap(w, h)
        pix.fill(QColor(239, 246, 255))

        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(QColor(147, 197, 253), 2))
        painter.setBrush(QColor(255, 255, 255))
        painter.drawRoundedRect(8, 8, w - 16, h - 16, 12, 12)
        painter.setBrush(QColor(37, 99, 235))
        painter.setPen(Qt.NoPen)
        cx, cy = w // 2, h // 2 - 12
        tri = QPolygon(
            [
                QPoint(cx - 18, cy - 22),
                QPoint(cx - 18, cy + 22),
                QPoint(cx + 22, cy),
            ]
        )
        painter.drawPolygon(tri)
        painter.setPen(QColor(15, 39, 68))
        font = QFont("Segoe UI", 11)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(
            0,
            h - 48,
            w,
            20,
            int(Qt.AlignHCenter | Qt.AlignVCenter),
            "Video File",
        )
        painter.setPen(QColor(91, 107, 124))
        font2 = QFont("Segoe UI", 9)
        painter.setFont(font2)
        fmt = self._video_format_label(item)
        painter.drawText(
            0,
            h - 28,
            w,
            18,
            int(Qt.AlignHCenter | Qt.AlignVCenter),
            f"{fmt}  ·  {format_bytes(item.size_bytes or 0)}",
        )
        painter.end()
        return pix

    def _show_preview(self, item: RecoveredFile, large: bool = False) -> None:
        ext = (item.extension or "").lower().lstrip(".")
        is_video = ext in VIDEO_EXTS or (item.mime_type or "").startswith("video/")
        is_thumb = self._is_thumbnail_only(item)

        meta_lines = [
            item.file_name or "(unnamed)",
            self._format_taken(item),
            f"Size: {format_bytes(item.size_bytes or 0)}",
        ]
        if item.width and item.height:
            meta_lines.append(f"Resolution: {item.width}x{item.height}")
            if is_thumb:
                meta_lines.append("Warning: thumbnail only — not original camera resolution")
        if is_thumb:
            meta_lines.append("Preview source: thumbnail/cache copy")
        elif item.cached_data:
            meta_lines.append("Preview source: validated cached bytes")
        else:
            meta_lines.append("Preview source: original/volume read")
        if is_video:
            meta_lines.insert(1, f"Format: {self._video_format_label(item)}")
            if item.duration_sec:
                meta_lines.append(f"Duration: {item.duration_sec:.1f}s")
            meta_lines.append("Preview: icon only (raw sectors not playable)")
        if item.meta_label:
            meta_lines.append(item.meta_label)
        if item.integrity_label:
            meta_lines.append(f"Integrity: {item.integrity_label}")
        if item.original_path:
            meta_lines.append(item.original_path)

        # Preview stays read-only: load from validated cache/source/volume without
        # mutating the source disk, then validate before attempting to display.
        data = PreviewEngine.load_file_data(
            item,
            max_bytes=min(
                int(item.size_bytes or PREVIEW_READ_MAX_BYTES) or PREVIEW_READ_MAX_BYTES,
                PREVIEW_READ_MAX_BYTES,
            ),
        )

        # If this looks like a truncated photo stub, try a full mobile pull for preview.
        if (
            data
            and ext in ("jpg", "jpeg", "png", "webp", "gif")
            and (
                media_bytes_are_preview_stub(item, data)
                or not image_payload_complete(data, ext)
            )
            and item.source_kind == "mobile"
            and item.device_id
            and (item.original_path or "").startswith("/")
        ):
            try:
                client = AdbClient()
                if not client.available():
                    client.adb_path = ensure_local_adb()
                tmp = os.path.join(
                    tempfile.gettempdir(),
                    "wise_full_preview_{}".format(os.path.basename(item.file_name or "img.jpg")),
                )
                timeout = min(180, max(60, int(item.size_bytes or 0) // (512 * 1024) + 60))
                if client.pull(item.device_id, item.original_path, tmp, timeout=timeout):
                    full = _safe_read_file_bytes(tmp, max_bytes=PREVIEW_READ_MAX_BYTES + 1)
                    if full and len(full) > len(data):
                        data = full
                        item.local_cache_path = tmp
                        if image_payload_complete(full, ext):
                            _maybe_store_cached_data(item, full, limit=PREVIEW_CACHE_MAX_BYTES)
                            meta_lines.append("Preview upgraded: full phone pull")
                        else:
                            meta_lines.append("Warning: photo still incomplete after full pull")
            except Exception:
                pass

        pix = QPixmap()
        if is_video:
            pix = self._make_video_icon(item, large=large)
            self.preview_image.setPixmap(pix)
            self.preview_image.setText("")
        elif data and ext in ("jpg", "jpeg", "png", "gif", "bmp", "webp"):
            incomplete = media_bytes_are_preview_stub(item, data) or not image_payload_complete(
                data, ext
            )
            ok, reason = validate_recovered_content_detail(data, ext)
            if not ok:
                item.cached_data = None
                item.integrity = INTEGRITY_UNRECOVERABLE
                item.integrity_label = "Poor"
                item.integrity_score = min(int(item.integrity_score or 15), 15)
                item.integrity_reason = (
                    "Preview rejected — {}.".format(reason or "validation failed")
                )
                wiped = "wiped" in (reason or "").lower() or "trim" in (reason or "").lower()
                self.preview_image.setPixmap(QPixmap())
                self.preview_image.setText(
                    "Clusters wiped\n(TRIM / overwrite)"
                    if wiped
                    else "Preview blocked\n({})".format(reason or "invalid image")
                )
                self.preview_meta.setText("\n".join(meta_lines + [item.integrity_reason]))
                return
            if incomplete:
                item.integrity = INTEGRITY_PARTIAL
                item.integrity_label = INTEGRITY_LABELS.get(
                    INTEGRITY_PARTIAL, "Partial Recovery (50% Chance)"
                )
                item.integrity_score = min(int(item.integrity_score or 50), 50)
                item.integrity_reason = (
                    "Incomplete photo — missing end of file (gray/blank bottom is expected)."
                )
                if "Incomplete photo" not in (item.meta_label or ""):
                    item.meta_label = (
                        (item.meta_label + ", ") if item.meta_label else ""
                    ) + "Incomplete photo (truncated)"
                meta_lines.append("WARNING: Incomplete photo (truncated / gray bottom)")
                meta_lines.append("Tip: Recover may re-pull the full file from the phone.")
            else:
                # Validated preview bytes ≤25MB are already cached by PreviewEngine
                if len(data) <= PREVIEW_CACHE_MAX_BYTES:
                    _maybe_store_cached_data(item, data, limit=PREVIEW_CACHE_MAX_BYTES)
            preview_bytes = data[: min(len(data), 8 * 1024 * 1024)]
            ok = pix.loadFromData(QByteArray(preview_bytes))
            if not ok:
                img = QImage.fromData(preview_bytes)
                if not img.isNull():
                    pix = QPixmap.fromImage(img)
            if not pix.isNull():
                scaled = pix.scaled(
                    340 if large else 240,
                    280 if large else 220,
                    Qt.KeepAspectRatio,
                    Qt.SmoothTransformation,
                )
                self.preview_image.setPixmap(scaled)
                self.preview_image.setText("")
            else:
                item.cached_data = None
                self.preview_image.setPixmap(QPixmap())
                self.preview_image.setText(
                    "Invalid image bytes\n(extension looks like image, content does not)"
                )
        elif data and ext in (
            "txt", "csv", "log", "md", "json", "xml", "ini", "cfg", "html", "htm", "rtf"
        ):
            # Show document text instead of "No image preview"
            try:
                text = data[:8000].decode("utf-8")
            except UnicodeDecodeError:
                try:
                    text = data[:8000].decode("gbk", errors="replace")
                except Exception:
                    text = data[:8000].decode("latin-1", errors="replace")
            text = text.replace("\x00", "")
            preview = text if text.strip() else "(empty file — 0 readable characters)"
            if len(data) > 8000:
                preview += "\n\n… (preview truncated)"
            self.preview_image.setPixmap(QPixmap())
            self.preview_image.setText(preview)
            meta_lines.append("Document preview: text content")
            # Re-score: tiny intact txt was wrongly Red before this fix
            if data and validate_recovered_content(data, ext):
                assess_recovery_integrity(item)
                if item.integrity_label:
                    # refresh integrity line in meta
                    meta_lines = [
                        ln
                        for ln in meta_lines
                        if not ln.startswith("Integrity:")
                    ]
                    meta_lines.append(f"Integrity: {item.integrity_label}")
            if int(item.size_bytes or 0) <= 16 and not item.cached_data:
                meta_lines.append(
                    "Note: file is tiny — if you expected a longer document, "
                    "the original may already be overwritten (only this remnant remains)."
                )
            elif int(item.size_bytes or 0) <= 16 and item.cached_data:
                meta_lines.append(
                    "Small text file — content is fully cached and recoverable."
                )
        elif data and ext in ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"):
            self.preview_image.setPixmap(QPixmap())
            ok = validate_recovered_content(data, ext)
            self.preview_image.setText(
                f"{ext.upper()} document\n"
                + (
                    "Bytes look valid — recover to open in Office/PDF reader"
                    if ok
                    else "Content incomplete / overwritten\nRecovery may fail"
                )
            )
            if not ok:
                item.cached_data = None
            meta_lines.append(
                "Document bytes validated" if ok else "Document validation failed"
            )
        else:
            tier = normalize_integrity_tier(item.integrity)
            if tier in ("unrecoverable", "unknown") and "MFT" in (item.meta_label or ""):
                self.preview_image.setPixmap(QPixmap())
                self.preview_image.setText(
                    "Metadata only\n(file content missing / overwritten)"
                )
            else:
                self.preview_image.setPixmap(QPixmap())
                self.preview_image.setText("No image preview\n(raw/unsupported)")

        self.preview_meta.setText("\n".join(meta_lines))
        if large and not pix.isNull() and not is_video:
            dlg = QMessageBox(self)
            dlg.setWindowTitle("Preview Confirmation")
            dlg.setText(
                f"Is this the file you just deleted?\n{item.file_name}\n{self._format_taken(item)}"
            )
            dlg.setIconPixmap(
                pix.scaled(320, 320, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            )
            dlg.setStandardButtons(QMessageBox.Ok)
            dlg.exec()
        elif large and is_video:
            QMessageBox.information(
                self,
                "Video File",
                f"{item.file_name}\n"
                f"Format: {self._video_format_label(item)}\n"
                f"Size: {format_bytes(item.size_bytes or 0)}\n\n"
                "Recover the file first to play it in a media player.",
            )

    def _row_is_checked(self, row: int) -> bool:
        """True only when column-0 checkbox is explicitly checked."""
        if row < 0 or row >= self.table.rowCount():
            return False
        cell = self.table.item(row, 0)
        if cell is None:
            return False
        if not (cell.flags() & Qt.ItemIsUserCheckable):
            return False
        return cell.checkState() == Qt.CheckState.Checked

    def checked_files(self) -> List[RecoveredFile]:
        """
        Return files for rows whose first-column checkbox is CHECKED.
        Unchecked rows are never included (row highlight alone does not count).
        """
        checked: List[RecoveredFile] = []
        for row in range(self.table.rowCount()):
            if not self._row_is_checked(row):
                continue
            if row >= len(self._visible):
                continue
            checked.append(self._visible[row])
        return checked

    def selected_files(self) -> List[RecoveredFile]:
        """Alias for checked_files() — recovery uses checkbox state only."""
        return self.checked_files()

    def recover_selected(self) -> None:
        # Strict: only first-column checkboxes; ignore row selection / unchecked rows.
        checked_items = self.checked_files()
        if not checked_items:
            QMessageBox.warning(
                self,
                "No Files Checked",
                "Please select/check at least one file to recover.",
            )
            return

        out = self._ensure_output_dir(prompt_if_missing=True)
        if not out:
            return

        sync_phone = (
            self.current_target() == "mobile"
            and self.chk_sync_phone.isChecked()
            and self.chk_sync_phone.isEnabled()
        )
        device_id = self.current_device_id()
        if sync_phone and not device_id:
            for it in checked_items:
                if it.device_id:
                    device_id = it.device_id
                    break
        if sync_phone and not device_id:
            QMessageBox.warning(
                self,
                "No Phone Selected",
                "Phone sync needs a connected ADB device, or uncheck gallery sync.",
            )
            return

        prefer_seek = checked_items[0].source_kind == "pc"
        total = len(checked_items)
        names = [it.file_name or f"item_{i + 1}" for i, it in enumerate(checked_items)]

        # Only hard-block true icon/tiny thumbs — Yellow/Red user files are recoverable
        thumbs = [it for it in checked_items if self._is_thumbnail_only(it)]
        recoverable_checked = [
            it for it in checked_items if not self._is_thumbnail_only(it)
        ]
        full_alts = [
            f
            for f in self._files
            if not self._is_thumbnail_only(f)
            and (f.extension or "").lower() in (
                "jpg", "jpeg", "png", "webp", "heic", "mp4", "mov", "txt", "pdf", "docx"
            )
            and (
                "Recycle" in (f.meta_label or "")
                or "Hot Vault" in (f.meta_label or "")
                or "Phone Shadow" in (f.meta_label or "")
                or "Just Deleted" in (f.meta_label or "")
                or "MediaStore" in (f.meta_label or "")
                or f.is_just_deleted
                or int(f.size_bytes or 0) >= 50 * 1024
            )
        ]

        # Pure junk-icon selection only — Yellow/Red originals must NOT take this path
        if thumbs and not recoverable_checked:
            on_mobile = self.current_target() == "mobile" or any(
                (it.source_kind or "") == "mobile" for it in checked_items
            )
            if on_mobile:
                tip = (
                    "All checked items are tiny gallery thumbnails / system cache icons,\n"
                    "not full original photos or videos.\n\n"
                )
            else:
                tip = (
                    "All checked items are tiny system icons "
                    "(e.g. NotifyIcon / IconCache, a few hundred bytes),\n"
                    "not your original photos or documents.\n\n"
                )
            if full_alts:
                tip += (
                    f"This list still has about {len(full_alts)} larger / more original candidate(s).\n"
                    "Recover those instead?"
                )
                reply = show_styled_message(
                    self,
                    "Tiny Icons Selected",
                    tip,
                    icon=QMessageBox.Icon.Warning,
                    buttons=QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if reply != int(QMessageBox.StandardButton.Yes):
                    return
                checked_items = full_alts[:80]
                total = len(checked_items)
                names = [it.file_name or f"item_{i + 1}" for i, it in enumerate(checked_items)]
                thumbs = []
            else:
                tip += (
                    "No larger originals were found in this scan.\n"
                    "Try Just Deleted / Quick Scan again, and keep recycle (do not empty)."
                )
                show_styled_message(
                    self,
                    "Tiny Icons Selected",
                    tip,
                    icon=QMessageBox.Icon.Warning,
                    buttons=QMessageBox.StandardButton.Ok,
                )
                return

        if thumbs and recoverable_checked:
            # Mixed: skip tiny icons, keep Yellow/Red/Green user files
            checked_items = list(recoverable_checked)
            show_styled_message(
                self,
                "Tiny Icons Skipped",
                f"Skipped {len(thumbs)} tiny icon/thumbnail item(s). "
                f"Will recover the remaining {len(checked_items)} file(s) "
                f"(including Yellow/Red if they still have recoverable bytes).",
                icon=QMessageBox.Icon.Information,
                buttons=QMessageBox.StandardButton.Ok,
            )
            if not checked_items:
                return
            total = len(checked_items)
            names = [it.file_name or f"item_{i + 1}" for i, it in enumerate(checked_items)]

        # Yellow / Red are allowed — warn only, never hard-block
        warn_items = [
            it
            for it in checked_items
            if normalize_integrity_tier(it.integrity)
            in (INTEGRITY_PARTIAL, INTEGRITY_UNRECOVERABLE, INTEGRITY_UNKNOWN)
        ]
        if warn_items and len(warn_items) == len(checked_items):
            reply = show_styled_message(
                self,
                "Partial / Low Integrity Recovery",
                (
                    f"All {len(checked_items)} checked file(s) are Yellow or Red.\n\n"
                    "Yellow: often still recoverable (preview/sample or partial bytes).\n"
                    "Red: may save little or nothing useful.\n\n"
                    "Continue Recover anyway?"
                ),
                icon=QMessageBox.Icon.Warning,
                buttons=QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != int(QMessageBox.StandardButton.Yes):
                return
        elif warn_items:
            # Mixed green + yellow/red — proceed without extra friction
            pass

        self.btn_recover.setEnabled(False)
        self.btn_scan.setEnabled(False)
        self.progress.setValue(0)
        self.progress_label.setText(f"Preparing to recover {total} checked file(s)...")

        def on_prog(pct: int, msg: str) -> None:
            # Map engine progress to per-file batch status when possible.
            label = msg
            if "Saving" in msg and "/" in msg:
                try:
                    part = msg.split("Saving", 1)[1].strip()
                    done_s, tot_s = part.split("/", 1)
                    done_i = int(done_s.strip())
                    if 1 <= done_i <= total:
                        label = (
                            f"Recovering {done_i}/{total}: "
                            f"{names[done_i - 1]}"
                        )
                except (ValueError, IndexError):
                    pass
            elif pct >= 100:
                label = f"Finished recovering {total} checked file(s)."
            self.progress.setValue(max(0, min(100, pct)))
            self.progress_label.setText(label)
            QApplication.processEvents()

        try:
            # Single pipeline call — engine processes checked list one-by-one (PC + ADB).
            result = recover_files_with_phone_sync(
                checked_items,
                out,
                prefer_seek=prefer_seek,
                sync_to_phone=sync_phone,
                device_serial=device_id,
                progress_cb=on_prog,
            )
            if (
                self.current_target() == "pc"
                and self.chk_restore_desktop.isChecked()
                and self.chk_restore_desktop.isEnabled()
            ):
                desk = restore_recovered_to_desktop(result.get("recovered") or checked_items)
                result["desktop_restore"] = desk
        except Exception as exc:
            show_styled_message(
                self,
                "Recover Failed",
                str(exc),
                icon=QMessageBox.Icon.Critical,
            )
            return
        finally:
            self.btn_recover.setEnabled(True)
            self.btn_scan.setEnabled(not (self._worker and self._worker.is_alive()))

        paths = result.get("local_paths") or []
        failed_n = max(0, total - len(paths))
        if not paths:
            show_styled_message(
                self,
                "Nothing Saved",
                "No bytes could be written for the checked file(s).\n\n"
                "Common causes: metadata-only MFT rows (red), overwritten content, "
                "or no recovery folder selected.",
                icon=QMessageBox.Icon.Warning,
            )
            return

        folder = result.get("local_folder") or os.path.dirname(paths[0])
        msg = (
            f"Recovered {len(paths)} of {total} checked file(s) to:\n{folder}"
        )
        if failed_n:
            msg += (
                f"\n\nFailed: {failed_n} "
                "(metadata-only or content validation failed)"
            )
        desk = result.get("desktop_restore")
        if desk:
            msg += (
                f"\n\nAlso restored to Desktop:\n"
                f"  Folder: {desk.get('desktop')}\n"
                f"  OK: {desk.get('ok')}  Failed: {desk.get('failed')}"
            )
        phone = result.get("phone_sync")
        if sync_phone and phone:
            ok_n = int(phone.get("ok") or 0)
            fail_n = int(phone.get("failed") or 0)
            remote = phone.get("remote_dir") or PHONE_GALLERY_DIR
            msg += (
                f"\n\nPhone gallery sync (checked files only):\n"
                f"  Pushed: {ok_n}\n  Failed: {fail_n}\n  Folder: {remote}"
            )
            self.progress_label.setText(
                f"Recovered {len(paths)}/{total} checked -> {folder} | Phone: {ok_n} synced"
            )
        else:
            self.progress_label.setText(
                f"Recovered {len(paths)}/{total} checked file(s) -> {folder}"
            )
        show_styled_message(self, "Recovery Complete", msg)
        try:
            QDesktopServices.openUrl(QUrl.fromLocalFile(folder))
        except Exception:
            pass

    def closeEvent(self, event) -> None:
        """Stop automatic protection cleanly when the application exits."""
        self._auto_protect_stop.set()
        try:
            if self._worker and self._worker.is_alive():
                self._worker.cancel()
        except Exception:
            pass
        super().closeEvent(event)


def main() -> int:
    # Single instance: close any older Wise window so updates always overwrite.
    try:
        kill_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kill_old_app.py")
        if os.path.isfile(kill_script):
            import importlib.util

            spec = importlib.util.spec_from_file_location("_wise_kill_old", kill_script)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                if hasattr(mod, "main"):
                    mod.main()
    except Exception:
        pass

    # Drop stale scan/carve caches so repeated scans do not fill C:\Users\...\Temp.
    try:
        freed, n = cleanup_wise_temp_cache(max_age_hours=24, max_total_bytes=400 * 1024 * 1024)
        if freed and os.environ.get("WISE_DEBUG", "").strip():
            print(
                "[boot] cache cleanup freed {} in {} file(s)".format(
                    format_bytes(freed), n
                ),
                flush=True,
            )
    except Exception:
        pass

    app = QApplication(sys.argv)
    app.setApplicationName("Wise Data Recovery")
    app.setStyle("Fusion")
    # Force a readable UI font (avoid missing-glyph / invisible text issues)
    font = QFont("Segoe UI", 10)
    app.setFont(font)
    app.setStyleSheet(STYLESHEET)

    win = MainWindow()
    win.show()
    win.raise_()
    win.activateWindow()
    # No build popup — title bar shows BUILD_ID; START_HERE.bat is the only launcher.
    print("[boot] BUILD={} file={}".format(BUILD_ID, os.path.abspath(__file__)), flush=True)
    return int(app.exec())


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        print("\n========== FATAL STARTUP ERROR ==========", file=sys.stderr, flush=True)
        traceback.print_exc()
        try:
            input("Press Enter to close...")
        except Exception:
            pass
        sys.exit(1)
