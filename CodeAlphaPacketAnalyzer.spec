# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for CodeAlpha Packet Analyzer (Windows x64).

Default: one-file release build -> dist/CodeAlphaPacketAnalyzer.exe
Troubleshooting one-directory build: set CODEALPHA_ONEDIR=1 -> dist/CodeAlphaPacketAnalyzer/CodeAlphaPacketAnalyzer.exe

Author: Rajesh Jillella
"""

import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

project_root = Path(SPECPATH).resolve()
onedir_mode = os.environ.get("CODEALPHA_ONEDIR", "0").strip() == "1"

scapy_hiddenimports = collect_submodules("scapy.layers") + [
    "scapy.arch.windows",
    "scapy.arch.libpcap",
]

datas = [
    (str(project_root / "samples" / "sample_capture.pcap"), "samples"),
]

a = Analysis(
    [str(project_root / "app.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=datas,
    hiddenimports=scapy_hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

if onedir_mode:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="CodeAlphaPacketAnalyzer",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,
        disable_windowed_traceback=False,
        uac_admin=False,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.zipfiles,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name="CodeAlphaPacketAnalyzer",
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.zipfiles,
        a.datas,
        [],
        name="CodeAlphaPacketAnalyzer",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=False,
        disable_windowed_traceback=False,
        uac_admin=False,
    )
