"""Original dark and light themes and protocol color palette for CodeAlpha Packet Analyzer.

Author: Rajesh Jillella
"""

from __future__ import annotations

from PySide6.QtGui import QColor


PROTOCOL_COLORS_DARK: dict[str, tuple[str, str]] = {
    # protocol_key: (background_hex, foreground_hex)
    "TCP": ("#172736", "#7CC4FA"),
    "UDP": ("#162925", "#6EE7B7"),
    "DNS": ("#1D283A", "#93C5FD"),
    "ARP": ("#2C2317", "#FCD34D"),
    "ICMP": ("#2B1E2E", "#F0ABFC"),
    "ICMPv6": ("#2B1E2E", "#F0ABFC"),
    "TLS / Encrypted": ("#242138", "#C4B5FD"),
    "TCP (Encrypted)": ("#242138", "#C4B5FD"),
    "QUIC / Encrypted": ("#242138", "#C4B5FD"),
    "UDP (Encrypted)": ("#242138", "#C4B5FD"),
    "IPv4 Fragment": ("#2B2418", "#FDBA74"),
    "IPv6 Fragment": ("#2B2418", "#FDBA74"),
    "Malformed": ("#36181E", "#FDA4AF"),
}

PROTOCOL_COLORS_LIGHT: dict[str, tuple[str, str]] = {
    "TCP": ("#EBF5FF", "#0C4A6E"),
    "UDP": ("#ECFDF5", "#065F46"),
    "DNS": ("#EFF6FF", "#1E40AF"),
    "ARP": ("#FFFBEB", "#92400E"),
    "ICMP": ("#FAF5FF", "#6B21A8"),
    "ICMPv6": ("#FAF5FF", "#6B21A8"),
    "TLS / Encrypted": ("#F5F3FF", "#5B21B6"),
    "TCP (Encrypted)": ("#F5F3FF", "#5B21B6"),
    "QUIC / Encrypted": ("#F5F3FF", "#5B21B6"),
    "UDP (Encrypted)": ("#F5F3FF", "#5B21B6"),
    "IPv4 Fragment": ("#FFF7ED", "#9A3412"),
    "IPv6 Fragment": ("#FFF7ED", "#9A3412"),
    "Malformed": ("#FEF2F2", "#991B1B"),
}


def protocol_row_colors(protocol: str, dark_mode: bool) -> tuple[QColor | None, QColor | None]:
    palette = PROTOCOL_COLORS_DARK if dark_mode else PROTOCOL_COLORS_LIGHT
    pair = palette.get(protocol)
    if pair is None:
        return None, None
    return QColor(pair[0]), QColor(pair[1])


DARK_QSS = """
QMainWindow, QDialog {
    background-color: #0F141B;
    color: #E5ECF4;
}
QWidget {
    color: #E5ECF4;
    font-family: "Segoe UI", "Inter", system-ui, sans-serif;
    font-size: 10pt;
}
QMenuBar {
    background-color: #131A23;
    border-bottom: 1px solid #243040;
    padding: 2px 6px;
}
QMenuBar::item:selected {
    background-color: #1F2B3A;
    border-radius: 4px;
}
QMenu {
    background-color: #161E29;
    border: 1px solid #2A3749;
}
QMenu::item:selected {
    background-color: #213247;
}
QFrame#ControlPanel, QFrame#FilterPanel, QFrame#DemoBanner {
    background-color: #141B24;
    border: 1px solid #233041;
    border-radius: 6px;
}
QFrame#DemoBanner {
    background-color: #12202B;
    border-color: #1F3E52;
}
QLabel#SectionTitle {
    color: #93A4B8;
    font-weight: 600;
    font-size: 9pt;
}
QLabel#FilterError {
    color: #FDA4AF;
    font-weight: 600;
}
QLabel#FilterOk {
    color: #6EE7B7;
}
QLineEdit, QComboBox, QSpinBox {
    background-color: #0D1218;
    border: 1px solid #2A3749;
    border-radius: 5px;
    padding: 5px 8px;
    color: #E5ECF4;
    selection-background-color: #2563EB;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border-color: #38BDF8;
}
QLineEdit[invalid="true"] {
    border-color: #F43F5E;
    background-color: #261218;
}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {
    background-color: #151C25;
    color: #64748B;
    border-color: #1F2937;
}
QPushButton {
    background-color: #1D2836;
    border: 1px solid #2E3D52;
    border-radius: 5px;
    padding: 5px 12px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #253447;
    border-color: #3E536E;
}
QPushButton:disabled {
    background-color: #141B24;
    color: #556478;
    border-color: #1E2836;
}
QPushButton#StartBtn {
    background-color: #0F766E;
    border-color: #14B8A6;
    color: #F0FDFA;
}
QPushButton#StartBtn:hover {
    background-color: #0D9488;
}
QPushButton#StartBtn:disabled {
    background-color: #152B2B;
    border-color: #1E3A3A;
    color: #5B7C7B;
}
QPushButton#StopBtn {
    background-color: #9F1239;
    border-color: #F43F5E;
    color: #FFF1F2;
}
QPushButton#StopBtn:hover {
    background-color: #BE123C;
}
QPushButton#StopBtn:disabled {
    background-color: #29161D;
    border-color: #3F1E29;
    color: #7D5360;
}
QPushButton#DemoBtn {
    background-color: #1D4ED8;
    border-color: #3B82F6;
    color: #EFF6FF;
}
QPushButton#DemoBtn:hover {
    background-color: #2563EB;
}
QTableView, QTreeWidget, QPlainTextEdit {
    background-color: #0C1117;
    border: 1px solid #222E3E;
    border-radius: 6px;
    gridline-color: #1B2533;
    selection-background-color: #1E3A5F;
    selection-color: #F8FAFC;
}
QHeaderView::section {
    background-color: #141C26;
    color: #A6B6C9;
    border: none;
    border-right: 1px solid #222E3E;
    border-bottom: 1px solid #222E3E;
    padding: 5px 8px;
    font-weight: 600;
}
QSplitter::handle {
    background-color: #1E293B;
}
QSplitter::handle:hover {
    background-color: #38BDF8;
}
QStatusBar {
    background-color: #131A23;
    border-top: 1px solid #243040;
    color: #CBD5E1;
}
QStatusBar QLabel {
    padding: 2px 8px;
}
"""


LIGHT_QSS = """
QMainWindow, QDialog {
    background-color: #F3F6FA;
    color: #0F172A;
}
QWidget {
    color: #0F172A;
    font-family: "Segoe UI", "Inter", system-ui, sans-serif;
    font-size: 10pt;
}
QMenuBar {
    background-color: #FFFFFF;
    border-bottom: 1px solid #CBD5E1;
    padding: 2px 6px;
}
QMenuBar::item:selected {
    background-color: #E2E8F0;
    border-radius: 4px;
}
QFrame#ControlPanel, QFrame#FilterPanel, QFrame#DemoBanner {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
}
QFrame#DemoBanner {
    background-color: #EFF6FF;
    border-color: #BFDBFE;
}
QLabel#SectionTitle {
    color: #475569;
    font-weight: 600;
    font-size: 9pt;
}
QLabel#FilterError {
    color: #BE123C;
    font-weight: 600;
}
QLabel#FilterOk {
    color: #047857;
}
QLineEdit, QComboBox, QSpinBox {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 5px;
    padding: 5px 8px;
    color: #0F172A;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border-color: #0284C7;
}
QLineEdit[invalid="true"] {
    border-color: #E11D48;
    background-color: #FFF1F2;
}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {
    background-color: #F1F5F9;
    color: #94A3B8;
}
QPushButton {
    background-color: #F1F5F9;
    border: 1px solid #CBD5E1;
    border-radius: 5px;
    padding: 5px 12px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #E2E8F0;
}
QPushButton:disabled {
    background-color: #F8FAFC;
    color: #94A3B8;
}
QPushButton#StartBtn {
    background-color: #0D9488;
    border-color: #0F766E;
    color: #FFFFFF;
}
QPushButton#StartBtn:hover {
    background-color: #0F766E;
}
QPushButton#StartBtn:disabled {
    background-color: #CCFBF1;
    border-color: #99F6E4;
    color: #5EEAD4;
}
QPushButton#StopBtn {
    background-color: #E11D48;
    border-color: #BE123C;
    color: #FFFFFF;
}
QPushButton#StopBtn:hover {
    background-color: #BE123C;
}
QPushButton#StopBtn:disabled {
    background-color: #FFE4E6;
    border-color: #FECDD3;
    color: #FDA4AF;
}
QPushButton#DemoBtn {
    background-color: #2563EB;
    border-color: #1D4ED8;
    color: #FFFFFF;
}
QPushButton#DemoBtn:hover {
    background-color: #1D4ED8;
}
QTableView, QTreeWidget, QPlainTextEdit {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    gridline-color: #E2E8F0;
    selection-background-color: #DBEAFE;
    selection-color: #0F172A;
}
QHeaderView::section {
    background-color: #F8FAFC;
    color: #334155;
    border: none;
    border-right: 1px solid #E2E8F0;
    border-bottom: 1px solid #CBD5E1;
    padding: 5px 8px;
    font-weight: 600;
}
QSplitter::handle {
    background-color: #CBD5E1;
}
QSplitter::handle:hover {
    background-color: #0284C7;
}
QStatusBar {
    background-color: #FFFFFF;
    border-top: 1px solid #CBD5E1;
    color: #334155;
}
QStatusBar QLabel {
    padding: 2px 8px;
}
"""
