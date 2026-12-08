# CodeAlpha Packet Analyzer (`CodeAlpha_BasicNetworkSniffer`)

**Author:** Rajesh Jillella  
**Program:** CodeAlpha Cyber Security Internship — Task 1  
**Target OS:** Windows 11 (Windows 10/11 x64)  
**Python Support:** Python 3.10 – 3.13 (x64, verified with Python 3.11)  
**Verified Dependencies:** `PySide6==6.12.1`, `scapy==2.8.0`, `pyinstaller==6.22.3`, `pytest==9.2.0`

CodeAlpha Packet Analyzer is a native Windows desktop network packet capture and inspection tool built with Python, PySide6, and Scapy. It provides a clean three-pane packet analysis workflow alongside a reusable command-line sniffer (`cli_sniffer.py`).

---

## Features

- **Native Desktop Window (`CodeAlpha Packet Analyzer`)**:
  - Network interface selector with loopback identification (`[Loopback] Npcap Loopback Adapter (\Device\NPF_Loopback)`), Refresh button, Start/Stop Capture, Clear, and configurable packet retention limit (default `10,000` packets with oldest-packet eviction).
  - Resizable three-pane workspace:
    1. **Packet Table** (`No.`, `Time`, `Source`, `Destination`, `Protocol`, `Length`, `Info`) — preserves original packet numbers and active row selection across display filtering.
    2. **Protocol Details Tree** — expandable Frame, Ethernet II / Loopback, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, and DNS layers. Separately labels **Captured Length** and **Original Wire Length** when available and shows **Payload Offset**.
    3. **Hex & ASCII Viewer** — monospaced byte offset, 16-byte hex columns, and printable ASCII view.
  - **Status Bar**: Live capture state, active interface/file, total packets received, retained packets, matching packets, and bounded worker-queue drops.
- **Two Labeled Filters**:
  - **Capture Filter (BPF)**: Applied before capture via Npcap/libpcap (e.g. `udp port 54321`).
  - **Display Filter**: Applied to retained packets (`tcp`, `udp`, `dns`, `arp`, `icmp`, `icmpv6`, `ip.addr == 127.0.0.1`, `udp.port == 54321`, `tcp.flags.syn == 1`, boolean `and`/`or`/`not`, parentheses). Invalid expressions report an inline error while preserving the last valid filter.
- **Passive Capture & Safe Decoding**:
  - Keeps packet data strictly local; writes to disk only on explicit **File > Export Capture**.
  - Keeps malformed or unsupported packets selectable with full raw bytes.
  - Refuses to decode IP fragments or encrypted TLS/QUIC/DTLS payloads as plaintext application messages.
- **Offline PCAP / PCAPNG & Export**:
  - **File > Open Capture** supports `.pcap` and `.pcapng`.
  - **File > Open Sample Capture** loads the bundled `samples/sample_capture.pcap` without requiring Npcap.
  - **File > Export Capture** lets you choose **All retained packets** or **Current filtered view**, and blocks exporting mixed incompatible link-layer types into a single `.pcap` file with an explanatory message.
- **Built-in Loopback UDP Demo & CLI**:
  - **Run UDP Demo** uses Python `socket` on `127.0.0.1` (`server port 54321`, ephemeral client port) to send `hello CodeAlpha` and reply `ack CodeAlpha`.
  - `cli_sniffer.py` shares the core decoder, display filter, PCAP reader, and UDP demo.

---

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
├── app.py                        # PySide6 GUI entry point
├── cli_sniffer.py                # Command-line sniffer entry point
├── CodeAlphaPacketAnalyzer.spec  # PyInstaller spec (one-file release & one-dir debug)
├── build_windows.ps1             # Windows PowerShell venv + test + build script
├── requirements.txt              # Runtime dependencies
├── requirements-build.txt        # Build & test dependencies
├── samples/
│   └── sample_capture.pcap       # Synthetic multi-protocol capture for offline viewing
├── scripts/
│   └── generate_sample_pcap.py   # Generator for sample_capture.pcap
├── codealpha_sniffer/
│   ├── __init__.py
│   ├── models.py                 # Qt-independent PacketRecord & PacketBuffer
│   ├── decoder.py                # Scapy & fallback IPv4/L2-L7 decoder + hex formatter
│   ├── display_filter.py         # Display filter tokenizer, parser, and evaluator
│   ├── capture_worker.py         # Interface discovery, Npcap diagnostics, bounded worker
│   ├── pcap_io.py                # PCAP/PCAPNG loader & linktype-checked PCAP exporter
│   ├── udp_demo.py               # 127.0.0.1:54321 UDP loopback demo
│   ├── cli.py                    # CLI implementation
│   └── gui/
│       ├── main_window.py        # Main desktop window & three-pane layout
│       ├── packet_table_model.py # QAbstractTableModel preserving No. & selection
│       ├── hex_view.py           # Monospaced hex + ASCII viewer
│       ├── qt_worker.py          # Qt signal bridge for background capture
│       ├── dialogs.py            # Error diagnostics, Export Scope, Demo Guide, About
│       └── theme.py              # Dark and light themes
└── tests/                        # Automated unit & integration tests
```

---

## Prerequisites (Windows 11 / Windows 10 x64)

1. **Python 3.10 – 3.13 (64-bit)** installed from [python.org](https://www.python.org/downloads/windows/).
2. **Npcap** (separate prerequisite for live packet capture only; offline PCAP viewing and the UDP Demo button work without Npcap):
   - Download from: <https://npcap.com/#download>
   - During setup, enable **Support loopback traffic ("Npcap Loopback Adapter")** if you want to capture the loopback UDP demo.
   - Leave *"Restrict Npcap driver access to Administrators only"* unchecked if you want normal-privilege users to capture packets without elevation.

---

## Running from Source (Windows PowerShell)

```powershell
# 1. Create and activate a virtual environment
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Launch the Desktop GUI
python app.py

# Or run the CLI sniffer / offline inspector / UDP demo
python cli_sniffer.py --list-interfaces
python cli_sniffer.py -r samples\sample_capture.pcap --verbose
python cli_sniffer.py --demo
```

---

## Building the Windows Executable (`CodeAlphaPacketAnalyzer.exe`)

Run the PowerShell build script from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_windows.ps1
```

This script:
1. Creates or reuses `.venv`
2. Installs `requirements-build.txt` (`PySide6`, `scapy`, `pyinstaller`, `pytest`)
3. Runs the automated `pytest` test suite
4. Builds the standalone one-file GUI executable at:
   `dist\CodeAlphaPacketAnalyzer.exe`

For troubleshooting missing Qt/Scapy dependencies, build a one-directory distribution instead:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_windows.ps1 -OneDir
# Output: dist\CodeAlphaPacketAnalyzer\CodeAlphaPacketAnalyzer.exe
```

Launch the executable at normal user privilege:

```powershell
.\dist\CodeAlphaPacketAnalyzer.exe
```

*(Only if Npcap was installed in Admin-only mode, right-click `CodeAlphaPacketAnalyzer.exe` and choose **Run as administrator** for live capture.)*

---

## Running the Loopback UDP Demo

1. Open **CodeAlpha Packet Analyzer**.
2. In the **Interface** dropdown, select your **Loopback** interface (for example, `[Loopback] Npcap Loopback Adapter (\Device\NPF_Loopback)`).
3. Enter `udp port 54321` in **Capture Filter (BPF)**.
4. Click **Start Capture**.
5. Click **Run UDP Demo**.
6. Two UDP packets appear in the packet table:
   - Packet 1: `127.0.0.1:<client_port>` → `127.0.0.1:54321` (`hello CodeAlpha`)
   - Packet 2: `127.0.0.1:54321` → `127.0.0.1:<client_port>` (`ack CodeAlpha`, with source and destination ports reversed)
7. Try Display Filters such as `udp.port == 54321` or `ip.addr == 127.0.0.1`.

---

## Interpreting Packet Details

- **Captured Length vs. Original Wire Length**: Shown separately in the **Frame** layer whenever the capture driver/file records both values (useful if packets were snaplen-truncated).
- **Payload Offset**: Byte offset from the start of the frame where transport/application payload begins (for example, `42 bytes` for `14-byte Ethernet + 20-byte IPv4 + 8-byte UDP`).
- **IPv4 Header Length (IHL)** & **TTL**: Shown inside the IPv4 layer (standard header is `5 (20 bytes)`).
- **Fragments & Encrypted Payloads**: Unreassembled IP fragments and TLS/DTLS/QUIC payloads are explicitly labeled and are never decoded as plaintext application messages.

---

## Troubleshooting Npcap on Windows

1. **Check whether Npcap is installed and running** in PowerShell:
   ```powershell
   Get-Service npcap
   ```
   The service status should be `Running`.
2. **If Npcap is missing**: Install it from <https://npcap.com/#download> and reboot if prompted.
3. **If permission is denied**: Either reinstall Npcap without Admin-only restriction, or right-click `CodeAlphaPacketAnalyzer.exe` and select **Run as administrator**.
4. **If loopback traffic does not appear**: Re-run the Npcap installer and ensure **Npcap Loopback Adapter** support is enabled, then click **Refresh** in the app and pick the `[Loopback]` interface.
5. **No Npcap available right now?** Use **File > Open Sample Capture** to explore `samples/sample_capture.pcap` offline.
