"""Main desktop window for CodeAlpha Packet Analyzer.

Author: Rajesh Jillella
"""

from __future__ import annotations

from pathlib import Path
import sys

from PySide6.QtCore import QItemSelection, Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStatusBar,
    QTableView,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__
from ..capture_worker import (
    CaptureErrorInfo,
    CaptureInterface,
    is_capture_provider_available,
    list_capture_interfaces,
)
from ..display_filter import DisplayFilterError, compile_display_filter
from ..models import DEFAULT_MAX_PACKETS, MAX_MAX_PACKETS, MIN_MAX_PACKETS, PacketBuffer, PacketRecord
from ..pcap_io import CaptureFileError, export_pcap_file, load_capture_file
from ..udp_demo import UdpDemoError, run_udp_demo
from .dialogs import AboutDialog, CaptureErrorDialog, DemoGuideDialog, ExportScopeDialog
from .hex_view import HexAsciiView
from .packet_table_model import PacketTableModel
from .qt_worker import QtCaptureController
from .theme import DARK_QSS, LIGHT_QSS


def resolve_sample_capture_path() -> Path | None:
    """Locate bundled samples/sample_capture.pcap in dev or PyInstaller bundles."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(getattr(sys, "_MEIPASS")) / "samples" / "sample_capture.pcap")
    candidates.append(Path(__file__).resolve().parent.parent.parent / "samples" / "sample_capture.pcap")
    candidates.append(Path.cwd() / "samples" / "sample_capture.pcap")
    for p in candidates:
        if p.is_file():
            return p
    return None


class CodeAlphaMainWindow(QMainWindow):
    """Primary desktop window with three resizable panes and live/offline capture controls."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(__app_name__)
        self.resize(1320, 840)

        self._dark_mode = True
        self._capture_state = "Idle"
        self._active_source_label = "None"
        self._selected_packet_number: int | None = None
        self._interfaces: list[CaptureInterface] = []

        self._packet_buffer = PacketBuffer(max_packets=DEFAULT_MAX_PACKETS)
        self._table_model = PacketTableModel(self._packet_buffer, self)
        self._controller = QtCaptureController(parent=self)

        # Coalescing batch buffer so high packet rates stay smooth on the GUI thread
        self._pending_batches: list[PacketRecord] = []
        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(60)
        self._flush_timer.timeout.connect(self._flush_pending_packets)

        self._build_menus()
        self._build_ui()
        self._connect_signals()
        self._apply_theme(dark=True)

        self.refresh_interfaces()
        self._update_controls()
        self._update_status_bar()

    def _build_menus(self) -> None:
        menu_bar = self.menuBar()

        file_menu = menu_bar.addMenu("&File")
        self.act_open = QAction("&Open Capture...", self)
        self.act_open.setShortcut(QKeySequence.StandardKey.Open)
        file_menu.addAction(self.act_open)

        self.act_open_sample = QAction("Open &Sample Capture", self)
        file_menu.addAction(self.act_open_sample)

        self.act_export = QAction("&Export Capture (PCAP)...", self)
        self.act_export.setShortcut(QKeySequence.StandardKey.Save)
        file_menu.addAction(self.act_export)

        file_menu.addSeparator()
        self.act_exit = QAction("E&xit", self)
        self.act_exit.setShortcut(QKeySequence.StandardKey.Quit)
        file_menu.addAction(self.act_exit)

        capture_menu = menu_bar.addMenu("&Capture")
        self.act_start = QAction("&Start Capture", self)
        self.act_start.setShortcut(QKeySequence("F5"))
        capture_menu.addAction(self.act_start)

        self.act_stop = QAction("S&top Capture", self)
        self.act_stop.setShortcut(QKeySequence("Shift+F5"))
        capture_menu.addAction(self.act_stop)

        self.act_refresh = QAction("&Refresh Interfaces", self)
        self.act_refresh.setShortcut(QKeySequence("F6"))
        capture_menu.addAction(self.act_refresh)

        capture_menu.addSeparator()
        self.act_clear = QAction("&Clear Packets", self)
        self.act_clear.setShortcut(QKeySequence("Ctrl+L"))
        capture_menu.addAction(self.act_clear)

        self.act_demo = QAction("Run &UDP Demo", self)
        self.act_demo.setShortcut(QKeySequence("Ctrl+D"))
        capture_menu.addAction(self.act_demo)

        view_menu = menu_bar.addMenu("&View")
        self.act_toggle_theme = QAction("Switch to &Light Theme", self)
        view_menu.addAction(self.act_toggle_theme)
        self.act_expand_all = QAction("&Expand All Protocol Layers", self)
        view_menu.addAction(self.act_expand_all)
        self.act_collapse_all = QAction("&Collapse All Protocol Layers", self)
        view_menu.addAction(self.act_collapse_all)

        help_menu = menu_bar.addMenu("&Help")
        self.act_demo_guide = QAction("Loopback UDP &Demo Guide", self)
        help_menu.addAction(self.act_demo_guide)
        self.act_about = QAction("&About CodeAlpha Packet Analyzer", self)
        help_menu.addAction(self.act_about)

    def _build_ui(self) -> None:
        central = QWidget(self)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(10, 8, 10, 6)
        root_layout.setSpacing(8)

        # Row 1: Capture Controls Panel
        ctrl_frame = QFrame()
        ctrl_frame.setObjectName("ControlPanel")
        ctrl_layout = QHBoxLayout(ctrl_frame)
        ctrl_layout.setContentsMargins(10, 8, 10, 8)
        ctrl_layout.setSpacing(8)

        iface_lbl = QLabel("Interface:")
        iface_lbl.setObjectName("SectionTitle")
        ctrl_layout.addWidget(iface_lbl)

        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(340)
        self.interface_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        ctrl_layout.addWidget(self.interface_combo, stretch=2)

        self.refresh_btn = QPushButton("Refresh")
        ctrl_layout.addWidget(self.refresh_btn)

        self.start_btn = QPushButton("Start Capture")
        self.start_btn.setObjectName("StartBtn")
        ctrl_layout.addWidget(self.start_btn)

        self.stop_btn = QPushButton("Stop Capture")
        self.stop_btn.setObjectName("StopBtn")
        ctrl_layout.addWidget(self.stop_btn)

        self.clear_btn = QPushButton("Clear")
        ctrl_layout.addWidget(self.clear_btn)

        self.demo_btn = QPushButton("Run UDP Demo")
        self.demo_btn.setObjectName("DemoBtn")
        self.demo_btn.setToolTip(
            "Exchanges 'hello CodeAlpha' and 'ack CodeAlpha' on 127.0.0.1:54321 using Python sockets."
        )
        ctrl_layout.addWidget(self.demo_btn)

        limit_lbl = QLabel("Retain Limit:")
        limit_lbl.setObjectName("SectionTitle")
        ctrl_layout.addWidget(limit_lbl)

        self.retention_spin = QSpinBox()
        self.retention_spin.setRange(MIN_MAX_PACKETS, MAX_MAX_PACKETS)
        self.retention_spin.setSingleStep(1000)
        self.retention_spin.setValue(DEFAULT_MAX_PACKETS)
        self.retention_spin.setSuffix(" pkts")
        self.retention_spin.setToolTip("Maximum retained packets in memory (oldest packets evicted first).")
        ctrl_layout.addWidget(self.retention_spin)

        root_layout.addWidget(ctrl_frame)

        # Row 2: Two Labeled Filters Panel
        filter_frame = QFrame()
        filter_frame.setObjectName("FilterPanel")
        filter_layout = QHBoxLayout(filter_frame)
        filter_layout.setContentsMargins(10, 7, 10, 7)
        filter_layout.setSpacing(8)

        cap_lbl = QLabel("Capture Filter (BPF):")
        cap_lbl.setObjectName("SectionTitle")
        filter_layout.addWidget(cap_lbl)

        self.capture_filter_edit = QLineEdit()
        self.capture_filter_edit.setPlaceholderText("e.g. udp port 54321 or tcp port 443")
        self.capture_filter_edit.setToolTip("Applied before capture via Npcap/BPF when Start Capture is clicked.")
        filter_layout.addWidget(self.capture_filter_edit, stretch=1)

        disp_lbl = QLabel("Display Filter:")
        disp_lbl.setObjectName("SectionTitle")
        filter_layout.addWidget(disp_lbl)

        self.display_filter_edit = QLineEdit()
        self.display_filter_edit.setPlaceholderText("e.g. tcp, udp, dns, arp, ip.addr == 127.0.0.1, udp.port == 54321")
        filter_layout.addWidget(self.display_filter_edit, stretch=2)

        self.apply_filter_btn = QPushButton("Apply")
        filter_layout.addWidget(self.apply_filter_btn)

        self.reset_filter_btn = QPushButton("Reset")
        filter_layout.addWidget(self.reset_filter_btn)

        self.filter_status_lbl = QLabel("Filter: All packets")
        self.filter_status_lbl.setObjectName("FilterOk")
        self.filter_status_lbl.setMinimumWidth(160)
        filter_layout.addWidget(self.filter_status_lbl)

        root_layout.addWidget(filter_frame)

        # Compact Demo Workflow Hint Banner
        demo_banner = QFrame()
        demo_banner.setObjectName("DemoBanner")
        banner_layout = QHBoxLayout(demo_banner)
        banner_layout.setContentsMargins(10, 5, 10, 5)
        banner_lbl = QLabel(
            "UDP Demo Workflow: Select the Loopback interface -> Set Capture Filter to 'udp port 54321' -> "
            "Start Capture -> Click Run UDP Demo (sends hello CodeAlpha / ack CodeAlpha on 127.0.0.1)."
        )
        banner_lbl.setWordWrap(True)
        banner_layout.addWidget(banner_lbl, stretch=1)

        banner_sample_btn = QPushButton("Open Sample Capture")
        banner_sample_btn.clicked.connect(self.open_sample_capture)
        banner_layout.addWidget(banner_sample_btn)

        banner_help_btn = QPushButton("Demo Guide")
        banner_help_btn.clicked.connect(self._show_demo_guide)
        banner_layout.addWidget(banner_help_btn)

        root_layout.addWidget(demo_banner)

        # Three Resizable Panes: Top = Packet Table, Bottom = Protocol Tree | Hex & ASCII
        self.main_splitter = QSplitter(Qt.Orientation.Vertical)

        self.packet_table = QTableView()
        self.packet_table.setModel(self._table_model)
        self.packet_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.packet_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.packet_table.setAlternatingRowColors(False)
        self.packet_table.setWordWrap(False)
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.verticalHeader().setDefaultSectionSize(24)

        header = self.packet_table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.packet_table.setColumnWidth(0, 68)
        self.packet_table.setColumnWidth(1, 100)
        self.packet_table.setColumnWidth(2, 185)
        self.packet_table.setColumnWidth(3, 185)
        self.packet_table.setColumnWidth(4, 110)
        self.packet_table.setColumnWidth(5, 76)

        self.bottom_splitter = QSplitter(Qt.Orientation.Horizontal)

        self.details_tree = QTreeWidget()
        self.details_tree.setHeaderLabels(["Protocol / Field", "Value"])
        self.details_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.details_tree.header().setStretchLastSection(True)

        self.hex_view = HexAsciiView()

        self.bottom_splitter.addWidget(self.details_tree)
        self.bottom_splitter.addWidget(self.hex_view)
        self.bottom_splitter.setSizes([640, 640])

        self.main_splitter.addWidget(self.packet_table)
        self.main_splitter.addWidget(self.bottom_splitter)
        self.main_splitter.setSizes([380, 340])

        root_layout.addWidget(self.main_splitter, stretch=1)
        self.setCentralWidget(central)

        # Status Bar
        status_bar = QStatusBar(self)
        self.setStatusBar(status_bar)

        self.status_state_lbl = QLabel("State: Idle")
        self.status_iface_lbl = QLabel("Interface: None")
        self.status_received_lbl = QLabel("Received: 0")
        self.status_retained_lbl = QLabel(f"Retained: 0 / {DEFAULT_MAX_PACKETS:,}")
        self.status_matching_lbl = QLabel("Matching: 0")
        self.status_dropped_lbl = QLabel("Queue Dropped: 0")

        for lbl in (
            self.status_state_lbl,
            self.status_iface_lbl,
            self.status_received_lbl,
            self.status_retained_lbl,
            self.status_matching_lbl,
            self.status_dropped_lbl,
        ):
            status_bar.addPermanentWidget(lbl)

    def _connect_signals(self) -> None:
        self.act_open.triggered.connect(self.open_capture_dialog)
        self.act_open_sample.triggered.connect(self.open_sample_capture)
        self.act_export.triggered.connect(self.export_capture_dialog)
        self.act_exit.triggered.connect(self.close)

        self.act_start.triggered.connect(self.start_capture)
        self.act_stop.triggered.connect(self.stop_capture)
        self.act_refresh.triggered.connect(self.refresh_interfaces)
        self.act_clear.triggered.connect(self.clear_packets)
        self.act_demo.triggered.connect(self.trigger_udp_demo)

        self.act_toggle_theme.triggered.connect(self._toggle_theme)
        self.act_expand_all.triggered.connect(self.details_tree.expandAll)
        self.act_collapse_all.triggered.connect(self.details_tree.collapseAll)
        self.act_demo_guide.triggered.connect(self._show_demo_guide)
        self.act_about.triggered.connect(self._show_about)

        self.refresh_btn.clicked.connect(self.refresh_interfaces)
        self.start_btn.clicked.connect(self.start_capture)
        self.stop_btn.clicked.connect(self.stop_capture)
        self.clear_btn.clicked.connect(self.clear_packets)
        self.demo_btn.clicked.connect(self.trigger_udp_demo)

        self.retention_spin.valueChanged.connect(self._on_retention_limit_changed)
        self.interface_combo.currentIndexChanged.connect(self._on_interface_changed)

        self.display_filter_edit.returnPressed.connect(self.apply_display_filter)
        self.apply_filter_btn.clicked.connect(self.apply_display_filter)
        self.reset_filter_btn.clicked.connect(self.reset_display_filter)

        self.packet_table.selectionModel().selectionChanged.connect(self._on_table_selection_changed)

        self._controller.packets_batched.connect(self._on_worker_packets_batched)
        self._controller.capture_started.connect(self._on_capture_started)
        self._controller.capture_stopped.connect(self._on_capture_stopped)
        self._controller.capture_error.connect(self._on_capture_error)

    def _apply_theme(self, dark: bool) -> None:
        self._dark_mode = dark
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(DARK_QSS if dark else LIGHT_QSS)
        self._table_model.set_dark_mode(dark)
        self.act_toggle_theme.setText("Switch to &Light Theme" if dark else "Switch to &Dark Theme")

    def _toggle_theme(self) -> None:
        self._apply_theme(not self._dark_mode)

    def refresh_interfaces(self) -> None:
        if self._controller.is_running:
            return
        current_id = self.interface_combo.currentData()
        self._interfaces = list_capture_interfaces()

        self.interface_combo.blockSignals(True)
        self.interface_combo.clear()
        if not self._interfaces:
            provider_ok, _ = is_capture_provider_available()
            label = (
                "No capture interfaces found (Npcap unavailable)"
                if not provider_ok
                else "No capture interfaces detected"
            )
            self.interface_combo.addItem(label, None)
        else:
            for iface in self._interfaces:
                self.interface_combo.addItem(iface.display_label, iface.device_id)
                idx = self.interface_combo.count() - 1
                self.interface_combo.setItemData(idx, iface.device_id, Qt.ItemDataRole.ToolTipRole)

            if current_id:
                restore_idx = self.interface_combo.findData(current_id)
                if restore_idx >= 0:
                    self.interface_combo.setCurrentIndex(restore_idx)
        self.interface_combo.blockSignals(False)

        self._sync_interface_status_label()
        self._update_controls()
        self._update_status_bar()

    def _on_interface_changed(self) -> None:
        self._sync_interface_status_label()
        self._update_controls()
        self._update_status_bar()

    def _sync_interface_status_label(self) -> None:
        if self._capture_state.startswith("Offline"):
            return
        iface_id = self.interface_combo.currentData()
        if iface_id:
            self._active_source_label = self.interface_combo.currentText()
        else:
            self._active_source_label = "None"

    def start_capture(self) -> None:
        if self._controller.is_running:
            return
        iface_id = self.interface_combo.currentData()
        if not iface_id:
            provider_ok, msg = is_capture_provider_available()
            if not provider_ok:
                from ..capture_worker import classify_capture_error

                err = classify_capture_error(msg, provider_available=False)
                CaptureErrorDialog(err, self).exec()
            else:
                QMessageBox.information(
                    self,
                    "No Interface Selected",
                    "Select a valid capture interface (or click Refresh) before starting live capture.",
                )
            return

        # Reset table/buffer cleanly for a new live capture session if coming from offline capture
        if self._capture_state.startswith("Offline"):
            self._clear_all_packets_internal()

        self._pending_batches.clear()
        self._active_source_label = self.interface_combo.currentText()
        bpf = self.capture_filter_edit.text().strip()
        self._controller.start_capture(str(iface_id), bpf)

    def stop_capture(self) -> None:
        if self._controller.is_running:
            self._controller.stop_capture()
        self._flush_pending_packets()

    def _on_capture_started(self, _iface_id: str) -> None:
        self._capture_state = "Capturing"
        if not self._flush_timer.isActive():
            self._flush_timer.start()
        self._update_controls()
        self._update_status_bar()

    def _on_capture_stopped(self) -> None:
        self._flush_timer.stop()
        self._flush_pending_packets()
        if self._capture_state == "Capturing":
            self._capture_state = "Stopped"
        self._update_controls()
        self._update_status_bar()

    def _on_capture_error(self, err_info: CaptureErrorInfo) -> None:
        self._flush_timer.stop()
        self._capture_state = "Stopped"
        self._update_controls()
        self._update_status_bar()
        CaptureErrorDialog(err_info, self).exec()

    def _on_worker_packets_batched(self, batch: list[PacketRecord], dropped_delta: int) -> None:
        if dropped_delta > 0:
            self._packet_buffer.dropped_queue += dropped_delta
        if batch:
            self._pending_batches.extend(batch)
        elif dropped_delta > 0:
            self._update_status_bar()

    def _flush_pending_packets(self) -> None:
        if not self._pending_batches:
            return
        batch = self._pending_batches
        self._pending_batches = []
        self._table_model.append_batch(batch)
        self._restore_selection_if_present()
        self._update_controls()
        self._update_status_bar()

    def _on_retention_limit_changed(self, value: int) -> None:
        self._table_model.set_max_packets(value)
        self._restore_selection_if_present()
        self._update_status_bar()

    def clear_packets(self) -> None:
        self._clear_all_packets_internal()
        if not self._controller.is_running and self._capture_state.startswith("Offline"):
            self._capture_state = "Idle"
            self._sync_interface_status_label()
        self._update_controls()
        self._update_status_bar()

    def _clear_all_packets_internal(self) -> None:
        self._pending_batches.clear()
        self._selected_packet_number = None
        self._table_model.clear()
        self.details_tree.clear()
        self.hex_view.set_bytes(None)

    def apply_display_filter(self) -> None:
        expr = self.display_filter_edit.text().strip()
        try:
            compiled = compile_display_filter(expr)
        except DisplayFilterError as exc:
            # Report invalid filter and preserve the last valid display filter
            self._set_filter_feedback(f"Invalid filter (previous filter kept): {exc}", valid=False)
            return

        self._table_model.set_display_filter(compiled)
        if expr:
            self._set_filter_feedback(
                f"Active: {expr} ({self._table_model.visible_count} matching)", valid=True
            )
        else:
            self._set_filter_feedback("Filter: All packets", valid=True)

        self._restore_selection_if_present()
        self._update_status_bar()

    def reset_display_filter(self) -> None:
        self.display_filter_edit.clear()
        self.apply_display_filter()

    def _set_filter_feedback(self, message: str, *, valid: bool) -> None:
        self.display_filter_edit.setProperty("invalid", "false" if valid else "true")
        self.display_filter_edit.style().unpolish(self.display_filter_edit)
        self.display_filter_edit.style().polish(self.display_filter_edit)
        self.filter_status_lbl.setObjectName("FilterOk" if valid else "FilterError")
        self.filter_status_lbl.style().unpolish(self.filter_status_lbl)
        self.filter_status_lbl.style().polish(self.filter_status_lbl)
        self.filter_status_lbl.setText(message)
        self.filter_status_lbl.setToolTip(message)

    def _on_table_selection_changed(self, selected: QItemSelection, _deselected: QItemSelection) -> None:
        indexes = selected.indexes()
        if not indexes:
            return
        row = indexes[0].row()
        rec = self._table_model.record_at(row)
        if rec is None:
            return
        self._selected_packet_number = rec.number
        self._populate_packet_details(rec)

    def _restore_selection_if_present(self) -> None:
        if self._selected_packet_number is None:
            return
        row = self._table_model.find_row_by_number(self._selected_packet_number)
        if row is not None:
            idx = self._table_model.index(row, 0)
            sel_model = self.packet_table.selectionModel()
            if sel_model is not None:
                sel_model.blockSignals(True)
                self.packet_table.selectRow(row)
                sel_model.blockSignals(False)
                self.packet_table.scrollTo(idx, QAbstractItemView.ScrollHint.EnsureVisible)
            rec = self._table_model.record_at(row)
            if rec is not None:
                self._populate_packet_details(rec)
        else:
            sel_model = self.packet_table.selectionModel()
            if sel_model is not None:
                sel_model.clearSelection()

    def _populate_packet_details(self, rec: PacketRecord) -> None:
        self.details_tree.clear()
        for idx, layer in enumerate(rec.layers):
            layer_item = QTreeWidgetItem([layer.name, layer.summary])
            font = layer_item.font(0)
            font.setBold(True)
            layer_item.setFont(0, font)
            for fld in layer.fields:
                child = QTreeWidgetItem([fld.name, fld.value])
                for sub in fld.children:
                    child.addChild(QTreeWidgetItem([sub.name, sub.value]))
                layer_item.addChild(child)
            self.details_tree.addTopLevelItem(layer_item)
            if idx in (0, len(rec.layers) - 1) or len(rec.layers) <= 4:
                layer_item.setExpanded(True)
        self.hex_view.set_bytes(rec.raw_bytes)

    def open_capture_dialog(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Capture File",
            str(Path.cwd()),
            "Capture Files (*.pcap *.pcapng *.cap);;PCAP Files (*.pcap);;PCAPNG Files (*.pcapng);;All Files (*)",
        )
        if file_path:
            self.load_capture_from_path(Path(file_path))

    def open_sample_capture(self) -> None:
        sample_path = resolve_sample_capture_path()
        if sample_path is None:
            QMessageBox.warning(
                self,
                "Sample Capture Missing",
                "Could not locate samples/sample_capture.pcap.",
            )
            return
        self.load_capture_from_path(sample_path)

    def load_capture_from_path(self, path: Path) -> None:
        # Stop live capture cleanly when switching capture sources
        if self._controller.is_running:
            self.stop_capture()

        try:
            records = load_capture_file(path, max_packets=self._packet_buffer.max_packets)
        except CaptureFileError as exc:
            QMessageBox.critical(self, "Failed to Open Capture", str(exc))
            return

        self._clear_all_packets_internal()
        self._table_model.append_batch(records)
        self._capture_state = f"Offline: {path.name}"
        self._active_source_label = f"File ({path.name})"
        if self._table_model.rowCount() > 0:
            self.packet_table.selectRow(0)
        self._update_controls()
        self._update_status_bar()

    def export_capture_dialog(self) -> None:
        total_retained = len(self._packet_buffer)
        filtered_records = self._table_model.filtered_records()
        if total_retained == 0:
            QMessageBox.information(self, "Nothing to Export", "There are no retained packets to export.")
            return

        scope_dlg = ExportScopeDialog(total_retained, len(filtered_records), self)
        if scope_dlg.exec() != ExportScopeDialog.DialogCode.Accepted:
            return

        scope = scope_dlg.selected_scope()
        records_to_export = filtered_records if scope == "filtered" else self._packet_buffer.all_records()

        save_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Capture as PCAP",
            str(Path.cwd() / "capture_export.pcap"),
            "PCAP Files (*.pcap)",
        )
        if not save_path:
            return
        if not save_path.lower().endswith(".pcap"):
            save_path += ".pcap"

        try:
            written = export_pcap_file(save_path, records_to_export)
        except CaptureFileError as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))
            return

        QMessageBox.information(
            self,
            "Export Complete",
            f"Exported {written} packet(s) ({scope} scope) to:\n{save_path}",
        )

    def trigger_udp_demo(self) -> None:
        try:
            result = run_udp_demo()
        except UdpDemoError as exc:
            QMessageBox.warning(self, "UDP Demo Error", str(exc))
            return

        msg = (
            f"Exchanged 2 UDP datagrams on {result.host} in {result.duration_ms:.2f} ms:\n\n"
            f"1) {result.host}:{result.client_port} -> {result.host}:{result.server_port}  "
            f"[{result.request_payload}]\n"
            f"2) {result.host}:{result.server_port} -> {result.host}:{result.client_port}  "
            f"[{result.reply_payload}]"
        )
        if not self._controller.is_running:
            msg += (
                "\n\nTip: To see these datagrams in the packet table, select your Loopback "
                "interface, set Capture Filter to 'udp port 54321', click Start Capture, "
                "and then click Run UDP Demo."
            )
        QMessageBox.information(self, "UDP Loopback Demo Completed", msg)

    def _show_demo_guide(self) -> None:
        DemoGuideDialog(self).exec()

    def _show_about(self) -> None:
        AboutDialog(self).exec()

    def _update_controls(self) -> None:
        running = self._controller.is_running
        has_iface = self.interface_combo.currentData() is not None
        has_packets = len(self._packet_buffer) > 0

        self.interface_combo.setEnabled(not running)
        self.refresh_btn.setEnabled(not running)
        self.act_refresh.setEnabled(not running)

        self.capture_filter_edit.setEnabled(not running)

        self.start_btn.setEnabled(not running and has_iface)
        self.act_start.setEnabled(not running and has_iface)

        self.stop_btn.setEnabled(running)
        self.act_stop.setEnabled(running)

        self.clear_btn.setEnabled(has_packets)
        self.act_clear.setEnabled(has_packets)

        self.act_export.setEnabled(has_packets)

    def _update_status_bar(self) -> None:
        self.status_state_lbl.setText(f"State: {self._capture_state}")
        self.status_iface_lbl.setText(f"Interface: {self._active_source_label}")
        self.status_received_lbl.setText(f"Received: {self._packet_buffer.total_received:,}")
        self.status_retained_lbl.setText(
            f"Retained: {len(self._packet_buffer):,} / {self._packet_buffer.max_packets:,}"
        )
        self.status_matching_lbl.setText(f"Matching: {self._table_model.visible_count:,}")
        self.status_dropped_lbl.setText(f"Queue Dropped: {self._packet_buffer.dropped_queue:,}")

    def closeEvent(self, event: QCloseEvent) -> None:
        self._flush_timer.stop()
        if self._controller.is_running:
            self._controller.stop_capture()
        super().closeEvent(event)
