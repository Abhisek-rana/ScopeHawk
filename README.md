# 🦅 ScopeHawk
**Scope-Controlled Vulnerability & Attack Surface Reconnaissance Tool**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Maintenance](https://img.shields.io/badge/Maintained%3F-yes-brightgreen)

ScopeHawk is a highly modular, automated vulnerability assessment and attack surface mapping tool. Built with Python, it orchestrates the entire network enumeration pipeline — from intelligent port scanning and service fingerprinting to automated CVE correlation, public exploit mapping, and presentation-ready reporting.

Designed for security practitioners, it strictly controls intrusive checks (Safe Mode) while providing comprehensive, actionable intelligence to accelerate the reconnaissance phase of penetration tests.

---

## 🚀 Key Capabilities

- **Smart Target Scanning** — Utilizes `python-nmap` with dynamic privilege capability checks for stealthy SYN/TCP scanning and accurate CPE generation.
- **Automated Threat Intelligence** — Queries the National Vulnerability Database (NVD) via API to correlate discovered services with known CVEs, utilizing exponential backoff for rate-limit resilience.
- **Exploit Weaponization Mapping** — Automatically cross-references discovered CVEs against:
  - Exploit-DB (via `searchsploit`)
  - Metasploit Framework module metadata
  - Public Proof-of-Concepts (PoCs) on GitHub
- **Custom Misconfiguration Plugins** — Deploys targeted active/passive checks for high-impact misconfigurations, including:
  - SMBv1 legacy protocol detection & null session access
  - MongoDB & Redis unauthenticated access
  - FTP anonymous logins & SMTP open relays
  - RDP NLA enforcement validation
- **Directory Enumeration** — Automatically detects web services (HTTP/HTTPS) and triggers `feroxbuster` for hidden path and file discovery.
- **CVSS Risk Engine** — Calculates contextual risk scores based on NVD thresholds and active plugin findings.
- **Executive Reporting** — Generates professional HTML and PDF (WeasyPrint) reports, alongside pipeline-friendly JSON and TXT exports.

---

## 📁 Pipeline Architecture

ScopeHawk executes a strictly ordered, 7-stage pipeline:

1. **Scanning** — Host discovery and deep service fingerprinting.
2. **Plugin Checks** — Execution of passive and (if authorized) active misconfiguration probes.
3. **CVE Lookup** — Version-based vulnerability mapping.
4. **Exploit Mapping** — Validation of public exploit availability.
5. **Web Enumeration** — Directory brute-forcing on detected web interfaces.
6. **Risk Scoring** — Unified severity calculation.
7. **Report Export** — Compilation of structured executive summaries.

---

## 🛠️ Prerequisites & Installation

### 1. System Dependencies

ScopeHawk relies on several external binaries for maximum efficiency:

- `nmap` — required for core scanning
- `exploitdb` (`searchsploit`) — required for Exploit-DB mapping
- `feroxbuster` — required for web directory enumeration
- WeasyPrint dependencies — required for PDF rendering (e.g. `libcairo2`, `libpango-1.0-0`)

### 2. Setup

Clone the repository and install the required Python packages:

```bash
git clone https://github.com/yourusername/ScopeHawk.git
cd ScopeHawk

# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Environment Configuration (Optional but Recommended)

To prevent rate-limiting during large assessments, add your NVD API key to a `.env` file in the root directory:

```
NVD_API_KEY=your_nvd_api_key_here
```

---

## 💻 Usage

ScopeHawk is designed to be executed against a **single target IP** to ensure strict engagement scope adherence. Running with `sudo` is recommended for raw socket access (SYN scans and OS detection).

**Basic Execution (Safe Mode ON)**
Performs standard scanning (top 1000 ports) and passive checks, outputting a PDF report.

```bash
sudo python3 scopehawk.py 192.168.1.10
```

**Aggressive Execution (Safe Mode OFF)**
Disables Safe Mode to allow intrusive checks, such as credential brute-forcing, null session testing, and active vulnerability probes. **Warning: Ensure you have explicit authorization before using this flag.**

```bash
sudo python3 scopehawk.py 192.168.1.10 --unsafe
```

**Aggressive Assessment (Intrusive Checks Allowed)**
Disables Safe Mode to allow credential checks/active probes, bypasses GitHub lookups to save time, and runs an aggressive Nmap scan.

```bash
sudo python3 scopehawk.py 10.10.10.50 --depth aggressive --unsafe --no-github
```

**Comprehensive Full-Port Scan with Custom Output**
Scans all 65,535 ports, utilizes the NVD API for speed, and saves the PDF report to a specific directory.

```bash
sudo python3 scopehawk.py 192.168.1.100 --depth full --use-api-key --output-path /home/user/reports/target_01.pdf
```

**Stealthy/Slow Scan**
Lowers the Nmap timing template to 1 (Sneaky) to evade basic intrusion detection systems, generating an HTML report.

```bash
sudo python3 scopehawk.py 10.0.0.5 --timing 1 --output html
```

**Unprivileged Scan (No Root/Sudo)**
Forces a standard TCP Connect scan (`-sT`) if you don't have root privileges, outputting a grep-friendly text summary.

```bash
python3 scopehawk.py 172.16.0.15 --scan-type connect --output txt
```

**CI/CD or Automation Integration**
Runs a fast scan (top 100 ports) with authenticated NVD lookups and outputs machine-readable JSON for pipeline parsing.

```bash
sudo python3 scopehawk.py 172.16.0.15 --depth quick --use-api-key --output json
```

---

## ⚙️ Command Line Arguments

| Argument | Description | Default |
|---|---|---|
| `target` | Target IP address (strictly single host). | Required |
| `--depth` | Nmap scan depth (`quick`, `standard`, `full`, `aggressive`). | `standard` |
| `--timing` | Nmap timing template (0 to 5). | `3` |
| `--scan-type` | Override scan type (`auto`, `syn`, `connect`). | `auto` |
| `--unsafe` | Disable safe-mode to allow active vulnerability/credential probes. | `False` |
| `--use-api-key` | Authenticate with NVD API via `.env` file. | `False` |
| `--no-github` | Disable GitHub PoC scraping to conserve rate limits. | `False` |
| `--output` | Report format (`pdf`, `json`, `txt`, `html`). | `pdf` |
| `--output-path` | Specify a custom file path for the generated report. | `output/` dir |

---

## ⚠️ Disclaimer

ScopeHawk is developed strictly for educational purposes, authorized security auditing, and ethical hacking.

The developer assumes no liability and is not responsible for any misuse, damage, or illegal activities conducted with this tool. Always obtain explicit, written permission from the target network owner before executing any scans. By using this software, you agree to these terms.

---

*Developed with 💻 and ☕ for the infosec community by **Abhisek Rana**.*