<p align="center">
  <img src="assets/image.png" alt="SpoofHound Logo" width="180" style="border-radius: 20px;" />
</p>

<h1 align="center">🐾 SpoofHound</h1>

<p align="center">
  <strong>Modern Internal SMTP Relay & P1/P2 Security Audit Suite</strong>
</p>

<p align="center">
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.9+-blue.svg?logo=python&logoColor=white" alt="Python"></a>
  <a href="https://github.com/ziadabdo99/SpoofHound"><img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platform"></a>
  <a href="https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49040"><img src="https://img.shields.io/badge/Security-CVE--2024--49040%20Audit-red.svg" alt="Security Focus"></a>
  <a href="#modern-gui-guide"><img src="https://img.shields.io/badge/Interface-GUI%20%2B%20CLI-blueviolet.svg" alt="Interface"></a>
</p>

**SpoofHound** is a professional, modular security audit tool designed to evaluate Microsoft Exchange and corporate SMTP environments for anonymous internal relay misconfigurations, authentication bypasses, and **P1 (Envelope)** vs. **P2 (Header)** sender spoofing vulnerabilities.

Available with both a **modern desktop graphical user interface (GUI)** and a **headless command-line interface (CLI)**.

---

## Table of Contents
- [Overview & Audit Objectives](#overview--audit-objectives)
- [Architecture](#architecture)
- [Prerequisites & Installation](#prerequisites--installation)
- [Modern GUI Guide](#modern-gui-guide)
  - [Launching the GUI](#launching-the-gui)
  - [Preset Audit Profiles](#preset-audit-profiles)
  - [Dynamic Posture Badges](#dynamic-posture-badges)
  - [Live Terminal Console & Export](#live-terminal-console--export)
  - [Thread-Safe Execution & Abort](#thread-safe-execution--abort)
- [CLI Guide](#cli-guide)
  - [Interactive Mode](#interactive-mode)
  - [Command-Line Flags & Automation](#command-line-flags--automation)
  - [CLI Usage Examples](#cli-usage-examples)
- [Security Considerations & Remediation](#security-considerations--remediation)
  - [P1 vs. P2 Disparities](#p1-vs-p2-disparities)
  - [Common Receive Connector Flaws](#common-receive-connector-flaws)
  - [CVE-2024-49040 & Exchange Protections](#cve-2024-49040--exchange-protections)
  - [Hardening Recommendations](#hardening-recommendations)
- [Testing & Verification](#testing--verification)

---

## Overview & Audit Objectives

In corporate Microsoft Exchange and hybrid email infrastructures, internal receive connectors are frequently configured to allow multi-function printers, scanners, backup appliances, and internal services to send notifications without authentication.

If these connectors are misconfigured (e.g., scoping to wide corporate subnets or granting anonymous users permission to submit as internal senders), an attacker on the internal network can forge messages appearing to originate from executives, IT support, or trusted internal addresses.

This tool evaluates:
1. **Anonymous Relay Access**: Whether an SMTP connector permits sending mail without issuing credentials or initiating TLS.
2. **Relay Control Enforcement**: Whether unauthorized relaying to destination mailboxes is rejected (`550 5.7.1 Unable to relay`).
3. **P1/P2 Disparity Handling**: Whether the server accepts messages where the envelope sender (`MAIL FROM`) does not match the MIME display header (`From:`), potentially bypassing client anti-spoofing indicators in Outlook.

---

## Architecture

The project is structured with a decoupled, modular design separating the core protocol engine from user interfaces:

```
SpoofHound/
├── smtp_core.py                  # Core engine: socket handling, protocol state machine, callbacks
├── smtp-spoof.py                 # Headless CLI: interactive prompts & scripted automation
├── gui.py                        # Desktop GUI: CustomTkinter responsive dark-mode interface
├── test_smtp_core.py             # Unit tests with mock SMTP server harness
├── internal_email_spoofing_guide.md # Technical reference on Exchange vulnerabilities & CVEs
├── requirements.txt              # Python package dependencies
└── README.md                     # Comprehensive project documentation
```

### Module Responsibilities
- **`smtp_core.py`**:
  - Implements `SMTPTester` and `AuditStatus` enumeration (`IDLE`, `RUNNING`, `VULNERABLE`, `SECURE_AUTH_REQUIRED`, `SECURE_RELAY_DENIED`, `ERROR`).
  - Implements the raw SMTP protocol dialogue (`EHLO` -> `MAIL FROM` -> `RCPT TO` -> `DATA` -> `QUIT`).
  - Streamlines event reporting via a decoupled `log_callback(level, message, status)`.
  - Supports cooperative cancellation via a `threading.Event` abort flag.
- **`smtp-spoof.py`**:
  - Pure CLI interface consuming `smtp_core.SMTPTester`.
  - Seamlessly handles both flag-based execution and interactive terminal prompts.
- **`gui.py`**:
  - Desktop GUI built with [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter).
  - Background worker threads prevent UI freezes during network operations.
  - Thread-safe UI polling via `queue.Queue`.

---

## Prerequisites & Installation

### Requirements
- Python 3.8 or higher.
- `pip` package manager.

### Installation
1. Clone or navigate into the repository:
   ```bash
   cd "mail tool"
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
   *Dependencies include `customtkinter>=5.2.0` and `dnspython>=2.0.0`.*

---

## Modern GUI Guide

### Launching the GUI
To start the modern desktop interface:
```bash
python gui.py
```

The GUI launches with a dark slate appearance (`#1a1a1a`), dual-panel responsive dashboard, and DPI-aware scaling.

---

### Preset Audit Profiles

The **Audit Profile / Scenario** dropdown provides quick configuration for standard audit use cases:

| Preset Name | Description | Pre-filled Fields |
| :--- | :--- | :--- |
| **Custom / Manual** | Fully customizable parameters for specific targets or credentials. | Unlocks all fields for manual entry. |
| **Internal Anonymous Relay Test** | Tests whether internal systems can send mail anonymously under typical service identities. | P1: `scanner@internal.domain`<br>P2: `scanner@internal.domain`<br>Display: `Internal Vulnerability Scanner` |
| **P1/P2 Disparity Audit** | Evaluates how the server and mail client handle external envelope senders paired with executive display headers. | P1: `external-audit@external-auditor.com`<br>P2: `ceo@internal.domain`<br>Display: `Chief Executive Officer` |

Selecting a preset updates the identity and payload fields immediately while preserving your configured target host, port, and timeout.

---

### Dynamic Posture Badges

The **Security Posture & Verdict** card displays real-time status banners with clear color coding:

- ⚪ **● READY**: Tool is idle and configured parameters are ready for auditing.
- 🔵 **⟳ AUDIT IN PROGRESS...**: Active SMTP exchange executing; connector access controls being tested.
- 🔴 **⚠ VULNERABLE: Anonymous Relay Accepted**: The SMTP connector accepted and queued an unauthenticated message. This indicates a high-risk internal relay misconfiguration.
- 🟢 **✔ SECURE: Authentication Required (530)**: The connector rejected the anonymous envelope sender with `530 5.7.57 Must issue a STARTTLS command first` or equivalent authentication enforcement.
- 🟢 **✔ PROTECTED: Relay Access Denied (550)**: The server accepted the connection but rejected delivery to the recipient (`550 5.7.1 Unable to relay`).
- 🟡 **✖ ERROR: Network / Connection Failed**: Target unreachable, connection timed out, or connection refused.

---

### Live Terminal Console & Export

- **Color-Coded Protocol Stream**:
  - Sent commands: `>> EHLO`, `>> MAIL FROM:<...>`, `>> RCPT TO:<...>`, `>> DATA`
  - Received responses: `<< 220 Banner`, `<< 250 OK`, `<< 530 Authentication Required`
  - Warning & Alert markers highlighted for rapid diagnosis.
- **Export Log to File**: Click **Export Log to File** to save the entire audit transcript with timestamps and server responses into a `.txt` or `.log` file for client deliverables or compliance records.
- **Clear Terminal**: Clears previous session output while keeping current configuration parameters intact.

---

### Thread-Safe Execution & Abort

- All network socket interactions run on an isolated background thread (`daemon=True`).
- If an audit targets an unresponsive host or high-latency network segment, click **Abort** at any time to instantly terminate socket polling and restore the interface to a ready state without freezing or hanging.

---

## CLI Guide

The headless command-line interface `smtp-spoof.py` is ideal for terminal environments, remote SSH sessions, penetration testing scripts, and automated CI/CD pipelines.

### Interactive Mode

If run without arguments, `smtp-spoof.py` enters guided interactive mode:
```bash
python smtp-spoof.py
```

You will be prompted for:
1. Target SMTP Relay / Exchange Server IP
2. Target Port (defaults to `25`)
3. Socket Timeout in seconds (defaults to `15`)
4. P1 Envelope Sender (`MAIL FROM`)
5. P2 Header Sender (`From:`)
6. P2 Display Name (optional, e.g., `IT Security Helpdesk`)
7. Recipient address (`RCPT TO`)
8. Email Subject
9. Multi-line message body (completed by pressing `Ctrl+Z` then `Enter` on Windows, or `Ctrl+D` on Linux/macOS)

---

### Command-Line Flags & Automation

```bash
python smtp-spoof.py [OPTIONS]
```

#### Available Flags

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host` | String | *Required for automation* | Internal SMTP Relay or Exchange Server IP/FQDN |
| `--port` | Integer | `25` | SMTP port (typically 25, 587, or 2525) |
| `--timeout` | Integer | `15` | Socket connection and read timeout in seconds |
| `--p1` | String | *Required for automation* | P1 Envelope Sender (used in `MAIL FROM:<...>`) |
| `--p2` | String | *Required for automation* | P2 Header Sender (used in `From: <...>` display header) |
| `--p2-name` | String | `""` | Optional display name for P2 header (e.g., `"CEO"`) |
| `--rcpt` | String | *Required for automation* | Destination recipient address (`RCPT TO:<...>`) |
| `--subject` | String | `"Internal Configuration Audit Test"` | Email subject line |
| `--body` | String | *Interactive prompt if omitted* | Message content body text |

---

### CLI Usage Examples

#### 1. Quick Non-Interactive Relay Check
```bash
python smtp-spoof.py \
  --host 192.168.1.50 \
  --port 25 \
  --p1 audit-scanner@internal.corp \
  --p2 audit-scanner@internal.corp \
  --p2-name "Security Scanner" \
  --rcpt admin@internal.corp \
  --subject "Internal Relay Verification" \
  --body "Verifying whether anonymous relay is accepted on internal connector."
```

#### 2. P1/P2 Header Disparity Testing
```bash
python smtp-spoof.py \
  --host 10.10.20.15 \
  --port 25 \
  --p1 external-relay@thirdparty-audit.com \
  --p2 ciso@internal.corp \
  --p2-name "Chief Information Security Officer" \
  --rcpt target-user@internal.corp \
  --subject "Action Required: Password Expiry Notification" \
  --body "Testing P1/P2 sender mismatch handling across internal connectors."
```

---

## Security Considerations & Remediation

### P1 vs. P2 Disparities
An email contains two sender identities:
- **P1 Sender (Envelope / `MAIL FROM`)**: Transmitted during SMTP negotiation. Mail Transfer Agents (MTAs) inspect this for delivery routing, NDR bounce handling, and SPF validation.
- **P2 Sender (MIME Header / `From:`)**: Encapsulated within the message payload. This is the address and friendly name rendered in end-user email clients such as Microsoft Outlook.

When internal connectors do not enforce sender identity parity, an unauthorized user can submit a valid P1 envelope while forging an executive or IT support P2 address, leading to high-impact **Business Email Compromise (BEC)**.

---

### Common Receive Connector Flaws
1. **Overly Broad IP Whitelisting**:
   - Setting Receive Connector network bindings to whole subnets (e.g., `10.0.0.0/16` or `192.168.0.0/24`) rather than specific static device IPs.
2. **Anonymous Users Assigned Relay Rights**:
   - Granting `Ms-Exch-SMTP-Accept-Any-Sender` or `Ms-Exch-SMTP-Accept-Authoritative-Domain-Sender` permissions to the `NT AUTHORITY\ANONYMOUS LOGON` group.

---

### CVE-2024-49040 & Exchange Protections
- **Vulnerability Summary**: Microsoft Exchange Server vulnerability where specifically malformed P2 `From:` headers bypass validation, tricking Outlook into displaying a trusted internal sender without standard external spoofing warnings.
- **Remediation**:
  - Install the latest Microsoft Exchange Server Cumulative Updates (CUs) and Security Updates (SUs).
  - Ensure the Exchange P2 header validation security feature is enabled (refer to Microsoft Security Update Guide for CVE-2024-49040).

---

### Hardening Recommendations

1. **Enforce Authentication**:
   - Require `AUTH LOGIN` / TLS for any application, script, or printer submitting email.
2. **Restrict Receive Connector IP Scopes**:
   - Limit anonymous receive connectors strictly to the individual IP addresses of necessary legacy devices (e.g., specific scanner hardware).
3. **Remove Anonymous Internal Sender Rights**:
   - In Exchange Management Shell, verify and remove anonymous permission to submit as authoritative internal domains:
     ```powershell
     Get-ReceiveConnector "Internal Relay" | Get-ADPermission -User "NT AUTHORITY\ANONYMOUS LOGON" | Where-Object { $_.ExtendedRights -match "ms-Exch-SMTP-Accept-Any-Sender" } | Remove-ADPermission
     ```
4. **Internal SPF / DMARC Inspection**:
   - Ensure that mail security gateways or transport rules validate sender authenticity even for internal or hybrid routing paths.
5. **Transport Rules for P1/P2 Mismatches**:
   - Configure Exchange Mail Flow Rules to inspect inbound or internally relayed messages where `Authentication-Results` indicates a mismatch or missing authentication, appending external warning disclaimers or routing to quarantine.

---

## Testing & Verification

The project includes automated unit test suites validating core engine logic and status evaluations using mock SMTP server interactions.

### Run Unit Tests
```bash
python -m unittest discover
```
*Expected result:*
```
Ran 7 tests in 0.006s
OK
```

### Compile Syntax Verification
```bash
python -m py_compile smtp_core.py smtp-spoof.py gui.py
```
*Verifies clean compilation of all modules with exit code 0.*

---

## 👨‍💻 Author

Developed with passion by **Ziad Abdo**
- **GitHub**: [@ziadabdo99](https://github.com/ziadabdo99)
- **Project**: [SpoofHound](https://github.com/ziadabdo99/SpoofHound)

---

## Disclaimer
This tool is intended strictly for authorized security auditing, administrative testing, and defensive posture validation. Unauthorized testing of mail servers without explicit written consent is illegal.
