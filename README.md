# GhosTrace
Digital Forensics and Investigation Toolkit
# GhosTrace

### Digital Forensics & Investigation Toolkit

GhosTrace is a Python-based digital forensics toolkit designed to assist in investigating and analyzing system activity across multiple forensic domains, including RAM, Disk, Operating System, and Network.

It collects system information, identifies potentially suspicious activity, builds investigation timelines, and generates structured forensic reports in HTML and JSON formats.

---

## Features

### 1. RAM Forensics
- Live process enumeration.
- Process resource and memory usage inspection.
- Parent-child process information.
- Suspicious process indicators.
- Threat scoring based on detected indicators.

### 2. Disk Forensics
- File hashing (MD5 and SHA-256).
- Hidden file detection.
- Large file identification.
- Suspicious file extension identification.
- Temporary file discovery.
- Disk partition information.

### 3. OS Forensics
- Operating system information.
- User account enumeration.
- Startup entry inspection.
- Installed software enumeration.
- Recently modified file discovery.
- Logged-in user information.

### 4. Network Forensics
- Active network connection inspection.
- Listening port enumeration.
- Network interface information.
- Network traffic statistics.
- ARP table inspection.
- DNS cache inspection.
- Routing table information.
- Optional live packet capture using Scapy.

### 5. Additional Capabilities
- **Event Timeline:** Combines collected forensic information into an investigation timeline.
- **VirusTotal Integration:** Checks suspicious file hashes against VirusTotal.
- **Threat Scoring:** Categorizes detected indicators by severity.
- **HTML Reports:** Generates interactive forensic investigation reports.
- **JSON Reports:** Exports structured investigation data.
- **Evidence ZIP:** Packages generated HTML and JSON reports.
- **GUI and CLI:** Supports graphical and command-line operation.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| psutil | Process and system information |
| Scapy | Network packet capture |
| Tkinter | Graphical user interface |
| VirusTotal API | File hash reputation checks |
| JSON | Structured forensic data |
| HTML / CSS / JavaScript | Investigation reports |

---

## 📂 Project Structure

```text
GhosTrace/
│
├── engine/
│   ├── dispatcher.py
│   └── reporter.py
│
├── module/
│   ├── disk_forensics.py
│   ├── ram_forensics.py
│   ├── os_forensics.py
│   ├── network_forensics.py
│   ├── timeline.py
│   └── virustotal.py
│
├── output/
│
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

---

## ⚙️ Installation

### Prerequisites

- Python 3.9 or newer.
- Git.
- Windows or a compatible Python environment.
- Administrator/root privileges for certain system inspection and packet capture operations.

### 1. Clone the repository

```bash
git clone https://github.com/imranansari033/GhosTrace.git
cd GhosTrace
```

### 2. Create a virtual environment

**Windows:**

```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

---

## ▶️ Usage

### Launch Graphical Interface

```bash
python main.py --gui
```

### Run All Forensic Modules

```bash
python main.py --all
```

### Run Selected Modules

RAM and Network:

```bash
python main.py --modules ram network
```

Disk Forensics:

```bash
python main.py --modules disk
```

OS Forensics:

```bash
python main.py --modules os
```

### Specify a Disk Scan Path

```bash
python main.py --modules disk --scan-path "C:\Users"
```

### Enable Network Packet Capture

```bash
python main.py --modules network --capture
```

Packet capture may require administrator/root privileges and a compatible network interface.

### Specify Network Interface

```bash
python main.py --modules network --capture --interface "Wi-Fi"
```

---

## 🦠 VirusTotal Integration

GhosTrace supports VirusTotal hash reputation checks for suspicious files identified during disk analysis.

To enable this feature, obtain an API key from:

https://www.virustotal.com/

Run:

```bash
python main.py --all --vt-key YOUR_VIRUSTOTAL_API_KEY
```

**Security Note:** Never commit your API key to GitHub or expose it in screenshots, logs, or public reports.

---

## 📊 Report Generation

After a forensic scan, GhosTrace generates:

| Report | Description |
|---|---|
| HTML | Interactive investigation report |
| JSON | Structured forensic results |
| ZIP | Package containing HTML and JSON reports |

Reports are saved in the `output/` directory by default.

---

## ⚠️ Disclaimer

GhosTrace is intended for educational purposes, authorized digital forensic investigations, and cybersecurity research.

- Only analyze systems and data you own or have explicit permission to investigate.
- Obtain appropriate authorization before collecting system or network information.
- Handle forensic evidence securely.
- Do not use this tool for unauthorized monitoring or surveillance.

The findings produced by automated analysis should be treated as investigation leads, not definitive proof of malicious activity.

---

## 👨‍💻 Author

**Imran Ansari**

BCA | Cybersecurity

GitHub: https://github.com/imranansari033

---

⭐ If you find GhosTrace useful, consider starring the repository!

**GhosTrace — Investigate. Analyze. Trace.**
