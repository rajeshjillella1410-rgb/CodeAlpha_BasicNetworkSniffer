"""Monospaced Hex and ASCII packet byte viewer widget.

Author: Rajesh Jillella
"""

from __future__ import annotations

from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QPlainTextEdit, QWidget

from ..decoder import format_hex_ascii


class HexAsciiView(QPlainTextEdit):
    """Read-only monospaced hex and ASCII dump widget."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFont(self._pick_monospaced_font())
        self.setPlaceholderText("Select a packet to inspect raw hexadecimal and ASCII bytes.")

    @staticmethod
    def _pick_monospaced_font() -> QFont:
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        font.setPointSize(10)
        return font

    def set_bytes(self, raw_bytes: bytes | None) -> None:
        if raw_bytes is None:
            self.clear()
            return
        self.setPlainText(format_hex_ascii(raw_bytes))
