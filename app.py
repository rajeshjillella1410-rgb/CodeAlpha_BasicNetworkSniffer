"""GUI entry point for CodeAlpha Packet Analyzer.

Author: Rajesh Jillella
CodeAlpha Cyber Security Internship - Task 1
"""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from codealpha_sniffer import __app_name__
from codealpha_sniffer.gui.main_window import CodeAlphaMainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setOrganizationName("CodeAlpha")
    window = CodeAlphaMainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
