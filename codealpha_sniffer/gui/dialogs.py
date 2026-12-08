"""Dialogs for capture error diagnostics, PCAP export scope, demo guide, and about info.

Author: Rajesh Jillella
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __author__, __version__
from ..capture_worker import CaptureErrorInfo


class CaptureErrorDialog(QDialog):
    """Diagnostic dialog distinguishing missing Npcap, permission issues, and interface/filter errors."""

    def __init__(self, err_info: CaptureErrorInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(err_info.title)
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        summary_lbl = QLabel(err_info.summary)
        summary_lbl.setWordWrap(True)
        summary_lbl.setStyleSheet("font-weight: 600;")
        layout.addWidget(summary_lbl)

        if err_info.guidance:
            steps_html = "<ul style='margin-left: 16px;'>" + "".join(
                f"<li style='margin-bottom: 6px;'>{self._linkify(step)}</li>" for step in err_info.guidance
            ) + "</ul>"
            steps_lbl = QLabel(steps_html)
            steps_lbl.setWordWrap(True)
            steps_lbl.setOpenExternalLinks(True)
            steps_lbl.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextBrowserInteraction | Qt.TextInteractionFlag.TextSelectableByMouse
            )
            layout.addWidget(steps_lbl)

        # Explicit Npcap download + PowerShell diagnostic row
        diag_row = QHBoxLayout()
        npcap_link = QLabel(f'Npcap Download: <a href="{err_info.npcap_url}">{err_info.npcap_url}</a>')
        npcap_link.setOpenExternalLinks(True)
        diag_row.addWidget(npcap_link)
        diag_row.addStretch(1)

        copy_btn = QPushButton(f"Copy: {err_info.diagnostic_cmd}")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(err_info.diagnostic_cmd))
        diag_row.addWidget(copy_btn)
        layout.addLayout(diag_row)

        if err_info.raw_error:
            raw_title = QLabel("Diagnostic Error Details:")
            raw_title.setObjectName("SectionTitle")
            layout.addWidget(raw_title)

            raw_box = QPlainTextEdit()
            raw_box.setReadOnly(True)
            raw_box.setMaximumHeight(110)
            raw_box.setPlainText(err_info.raw_error)
            layout.addWidget(raw_box)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)

    @staticmethod
    def _linkify(text: str) -> str:
        url = "https://npcap.com/#download"
        if url in text:
            return text.replace(url, f'<a href="{url}">{url}</a>')
        return text


class ExportScopeDialog(QDialog):
    """Explicit export scope selector: all retained packets vs current filtered view."""

    def __init__(self, total_retained: int, filtered_count: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Export Capture to PCAP")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        prompt = QLabel("Select which packets to write to the PCAP file:")
        prompt.setWordWrap(True)
        layout.addWidget(prompt)

        self.scope_group = QButtonGroup(self)
        self.radio_filtered = QRadioButton(f"Current filtered view ({filtered_count} packets)")
        self.radio_all = QRadioButton(f"All retained packets ({total_retained} packets)")
        self.scope_group.addButton(self.radio_filtered)
        self.scope_group.addButton(self.radio_all)

        if filtered_count > 0:
            self.radio_filtered.setChecked(True)
        else:
            self.radio_filtered.setEnabled(False)
            self.radio_all.setChecked(True)

        if total_retained == 0:
            self.radio_all.setEnabled(False)

        layout.addWidget(self.radio_filtered)
        layout.addWidget(self.radio_all)

        note = QLabel(
            "Note: Standard PCAP files require all exported packets to share a single link-layer type."
        )
        note.setWordWrap(True)
        note.setObjectName("SectionTitle")
        layout.addWidget(note)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def selected_scope(self) -> str:
        return "filtered" if self.radio_filtered.isChecked() else "all"


class DemoGuideDialog(QDialog):
    """Explains the Loopback UDP Demo and offline sample capture workflow."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Loopback UDP Demo Guide")
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        guide = QLabel(
            "<h3>Loopback UDP Demo Workflow</h3>"
            "<ol>"
            "<li>In the <b>Interface</b> selector, choose your <b>Loopback</b> capture interface "
            "(e.g., <i>[Loopback] Npcap Loopback Adapter (\\Device\\NPF_Loopback)</i>).</li>"
            "<li>Set <b>Capture Filter (BPF)</b> to: <code>udp port 54321</code></li>"
            "<li>Click <b>Start Capture</b>.</li>"
            "<li>Click <b>Run UDP Demo</b>. Python sends <code>hello CodeAlpha</code> from an ephemeral "
            "client port to <code>127.0.0.1:54321</code> and returns <code>ack CodeAlpha</code> back to the client port.</li>"
            "<li>Observe both UDP datagrams in the packet table with source and destination ports reversed on the reply.</li>"
            "</ol>"
            "<h4>No Npcap Installed?</h4>"
            "<p>Use <b>File &gt; Open Sample Capture</b> (or <b>File &gt; Open Capture</b>) to inspect "
            "offline PCAP/PCAPNG captures without Npcap.</p>"
        )
        guide.setWordWrap(True)
        guide.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(guide)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class AboutDialog(QDialog):
    """Application metadata dialog."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"About {__app_name__}")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        text = QLabel(
            f"<h3>{__app_name__}</h3>"
            f"<p><b>Version:</b> {__version__}<br>"
            f"<b>Author:</b> {__author__}<br>"
            "<b>Project:</b> CodeAlpha Cyber Security Internship — Task 1</p>"
            "<p>Built with Python, PySide6, and Scapy for passive live packet capture "
            "(via Npcap on Windows) and offline PCAP/PCAPNG inspection.</p>"
        )
        text.setWordWrap(True)
        layout.addWidget(text)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)
