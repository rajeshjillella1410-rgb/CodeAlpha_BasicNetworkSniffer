"""Qt table model wrapping PacketBuffer and active display filter.

Retains original packet numbers and tracks selection cleanly across filtering and eviction.

Author: Rajesh Jillella
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt

from ..display_filter import CompiledDisplayFilter, compile_display_filter
from ..models import PacketBuffer, PacketRecord
from .theme import protocol_row_colors


class PacketTableModel(QAbstractTableModel):
    """High-performance table model for live and offline packet inspection."""

    COLUMNS = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")

    def __init__(self, packet_buffer: PacketBuffer, parent: Any = None) -> None:
        super().__init__(parent)
        self.buffer = packet_buffer
        self._filter: CompiledDisplayFilter = compile_display_filter("")
        self._visible_records: list[PacketRecord] = []
        self.dark_mode: bool = True

    @property
    def active_filter(self) -> CompiledDisplayFilter:
        return self._filter

    @property
    def visible_count(self) -> int:
        return len(self._visible_records)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._visible_records)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        col = index.column()
        if row < 0 or row >= len(self._visible_records):
            return None
        rec = self._visible_records[row]

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return str(rec.number)
            if col == 1:
                return rec.time_display
            if col == 2:
                return rec.source
            if col == 3:
                return rec.destination
            if col == 4:
                return rec.protocol
            if col == 5:
                return str(rec.length)
            if col == 6:
                return rec.info
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (0, 1, 5):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        elif role == Qt.ItemDataRole.BackgroundRole:
            bg, _ = protocol_row_colors(rec.protocol, self.dark_mode)
            return bg
        elif role == Qt.ItemDataRole.ForegroundRole:
            _, fg = protocol_row_colors(rec.protocol, self.dark_mode)
            return fg
        elif role == Qt.ItemDataRole.UserRole:
            return rec.number
        return None

    def record_at(self, row: int) -> PacketRecord | None:
        if 0 <= row < len(self._visible_records):
            return self._visible_records[row]
        return None

    def find_row_by_number(self, packet_number: int | None) -> int | None:
        if packet_number is None:
            return None
        # Binary search since _visible_records is ordered by ascending packet number
        lo = 0
        hi = len(self._visible_records) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            num = self._visible_records[mid].number
            if num == packet_number:
                return mid
            if num < packet_number:
                lo = mid + 1
            else:
                hi = mid - 1
        return None

    def set_dark_mode(self, enabled: bool) -> None:
        self.dark_mode = enabled
        if self._visible_records:
            top_left = self.index(0, 0)
            bottom_right = self.index(len(self._visible_records) - 1, len(self.COLUMNS) - 1)
            self.dataChanged.emit(top_left, bottom_right, [Qt.ItemDataRole.BackgroundRole, Qt.ItemDataRole.ForegroundRole])

    def rebuild_from_buffer(self) -> None:
        self.beginResetModel()
        self._visible_records = [r for r in self.buffer.all_records() if self._filter.matches(r)]
        self.endResetModel()

    def set_display_filter(self, compiled_filter: CompiledDisplayFilter) -> None:
        self._filter = compiled_filter
        self.rebuild_from_buffer()

    def append_batch(self, records: list[PacketRecord]) -> None:
        """Append a decoded batch to PacketBuffer and update visible rows efficiently."""
        if not records:
            return
        prev_len = len(self.buffer)
        would_evict = (prev_len + len(records)) > self.buffer.max_packets

        if not would_evict:
            stored = self.buffer.extend(records)
            matching = [r for r in stored if self._filter.matches(r)]
            if matching:
                start = len(self._visible_records)
                end = start + len(matching) - 1
                self.beginInsertRows(QModelIndex(), start, end)
                self._visible_records.extend(matching)
                self.endInsertRows()
        else:
            self.buffer.extend(records)
            self.rebuild_from_buffer()

    def set_max_packets(self, limit: int) -> None:
        evicted = self.buffer.set_max_packets(limit)
        if evicted > 0:
            self.rebuild_from_buffer()

    def clear(self) -> None:
        self.beginResetModel()
        self.buffer.clear()
        self._visible_records.clear()
        self.endResetModel()

    def filtered_records(self) -> list[PacketRecord]:
        return list(self._visible_records)
