# Specification: Modern GUI for Internal SMTP Security Audit Tool

## 1. Overview
This specification details the architecture, UI design, and implementation plan for a modern desktop graphical user interface (GUI) wrapping the internal SMTP relay and P1/P2 spoofing security audit tool.

The tool enables security engineers and system administrators to evaluate Microsoft Exchange and corporate SMTP Receive Connectors for anonymous relaying, authentication enforcement, and P1 (Envelope) vs. P2 (Header) sender mismatches.

## 2. Architecture & File Layout
The codebase will follow a decoupled modular architecture:
- `smtp_core.py`: Pure Python core engine containing the `SMTPTester` class and audit verdict models, providing a callback-based interface for live log streaming and status events.
- `smtp-spoof.py`: Command-line interface importing `smtp_core.py`, preserving complete backward compatibility for automation, CI/CD, and headless terminal usage.
- `gui.py`: Modern desktop application built with `customtkinter`, running audit operations on a background daemon worker thread and updating the UI thread-safely via event queues.
- `requirements.txt`: Specifying `dnspython>=2.0.0` and `customtkinter>=5.2.0`.

## 3. Core Engine Specification (`smtp_core.py`)
### 3.1 Data Structures
```python
class AuditStatus(Enum):
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    VULNERABLE = "VULNERABLE"
    SECURE_AUTH_REQUIRED = "SECURE_AUTH_REQUIRED"
    SECURE_RELAY_DENIED = "SECURE_RELAY_DENIED"
    ERROR = "ERROR"
```

### 3.2 Audit Callback Contract
The `SMTPTester` accepts a callable: `log_callback(level: str, message: str, status: Optional[AuditStatus] = None)`.
- `level`: `"INFO"`, `"SEND"`, `"RECV"`, `"WARN"`, `"ALERT"`, `"SUCCESS"`.
- Supports cancellation via an `abort_flag` / `threading.Event`.

## 4. GUI Design Specification (`gui.py`)
### 4.1 Theme & Appearance
- Framework: `customtkinter` (Dark mode, native Windows DPI awareness).
- Dimensions: 1100 x 720 (resizable, minimum size 900 x 600).
- Color Palette: Dark slate background (`#1a1a1a`), card panels (`#2b2b2b`), accent blue/cyan for primary actions (`#1f538d` / `#148cd6`), red for vulnerabilities (`#d32f2f`), and green for secure findings (`#388e3c`).

### 4.2 Layout (Split Dashboard)
- **Left Column (Configuration Panel - 45% width):**
  - **Preset Selector:** Dropdown offering:
    1. *Internal Open Relay Audit* (p1=scanner@corp.local, p2=scanner@corp.local)
    2. *P1/P2 Disparity Audit* (p1=relay@corp.local, p2=executive@company.com)
    3. *Custom Audit*
  - **Connection Card:** Host IP/FQDN input, Port spinbox (default 25), Timeout slider (default 15s).
  - **Identities Card:** P1 Envelope Sender (`MAIL FROM`), P2 Header Sender (`From:`), P2 Display Name.
  - **Payload Card:** Recipient (`RCPT TO`), Subject, and multiline Message Body.
  - **Action Controls:** "Start Audit" button, "Abort" button, "Reset" button.
- **Right Column (Diagnostics & Results Panel - 55% width):**
  - **Audit Verdict Banner:** Distinct status badge indicating current posture:
    - *Gray:* Ready for audit
    - *Yellow:* Audit in progress...
    - *Red Alert:* Vulnerable — Anonymous Relay Accepted
    - *Green Check:* Secure — Authentication Required (530)
    - *Green Check:* Protected — Relay Access Denied (550)
  - **Live Terminal Log:** Scrollable, monospaced text console showing real-time timestamps, sent commands (`>>`), received responses (`<<`), and diagnostic markers.
  - **Footer Controls:** "Export Log to File", "Clear Terminal".

## 5. Threading & Concurrency
- Network I/O is strictly isolated to a `threading.Thread(daemon=True)`.
- A thread-safe `queue.Queue` delivers log entries and status transitions to the Tkinter main loop, polled every 50ms via `root.after()`, guaranteeing no UI freezes during connection timeouts.

## 6. Verification Plan
- Dependency installation: `pip install customtkinter`.
- Syntax compilation: `python -m py_compile smtp_core.py smtp-spoof.py gui.py`.
- Headless CLI verification: `python smtp-spoof.py --help`.
- GUI launch smoke test: launch `gui.py` briefly and verify widget hierarchy initializes cleanly.
