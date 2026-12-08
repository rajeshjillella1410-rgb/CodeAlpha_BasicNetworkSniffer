"""Qt signal bridge for background Scapy packet capture.

Author: Rajesh Jillella
"""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from ..capture_worker import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_WORKER_QUEUE_SIZE,
    CaptureErrorInfo,
    CaptureWorkerSession,
    classify_capture_error,
)


class QtCaptureController(QObject):
    """Wraps CaptureWorkerSession and delivers batches/errors/state via Qt signals."""

    packets_batched = Signal(list, int)  # list[PacketRecord], dropped_delta
    capture_started = Signal(str)
    capture_stopped = Signal()
    capture_error = Signal(object)  # CaptureErrorInfo

    def __init__(
        self,
        *,
        queue_maxsize: int = DEFAULT_WORKER_QUEUE_SIZE,
        batch_size: int = DEFAULT_BATCH_SIZE,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._queue_maxsize = queue_maxsize
        self._batch_size = batch_size
        self._session: CaptureWorkerSession | None = None
        self._stopping = False

    @property
    def is_running(self) -> bool:
        return self._session is not None and self._session.is_running

    def start_capture(self, interface_id: str, capture_filter: str = "") -> None:
        self.stop_capture()
        self._stopping = False

        session = CaptureWorkerSession(
            interface_id=interface_id,
            capture_filter=capture_filter,
            queue_maxsize=self._queue_maxsize,
            batch_size=self._batch_size,
            on_batch=self._on_worker_batch,
            on_error=self._on_worker_error,
            on_stopped=self._on_worker_stopped,
        )
        try:
            session.start()
        except Exception as exc:
            err = classify_capture_error(exc)
            self.capture_error.emit(err)
            return

        self._session = session
        self.capture_started.emit(interface_id)

    def stop_capture(self) -> None:
        session = self._session
        if session is None:
            return
        self._stopping = True
        self._session = None
        session.stop(timeout=2.5)
        self.capture_stopped.emit()

    def _on_worker_batch(self, batch: list, dropped_delta: int) -> None:
        self.packets_batched.emit(batch, dropped_delta)

    def _on_worker_error(self, err_info: CaptureErrorInfo) -> None:
        self.capture_error.emit(err_info)

    def _on_worker_stopped(self) -> None:
        if not self._stopping:
            self._session = None
            self.capture_stopped.emit()
