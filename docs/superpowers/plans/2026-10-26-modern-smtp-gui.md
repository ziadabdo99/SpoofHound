# Modern SMTP GUI & Core Refactoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a modern CustomTkinter graphical interface and extract a decoupled core SMTP auditing engine supporting live log streaming and thread-safe execution.

**Architecture:** Split the existing tool into a reusable engine (`smtp_core.py`), a terminal CLI (`smtp-spoof.py`), and a multi-threaded dark-mode desktop GUI (`gui.py`) with preset templates and real-time diagnostic logs.

**Tech Stack:** Python 3, `customtkinter`, `dnspython`, `socket`, `threading`, `queue`.

**Spec:** [2026-10-26-modern-smtp-gui-design.md](file:///e:/projects/mail%20tool/docs/superpowers/specs/2026-10-26-modern-smtp-gui-design.md)

## Global Constraints
- Target environment: Windows with Python 3.14+
- UI framework: `customtkinter` with dark mode theme
- Zero UI freezing: Network I/O must run on background daemon threads and communicate via thread-safe queues
- Backward compatibility: `smtp-spoof.py` must retain identical CLI syntax and flags

---

### Task 1: Environment & Dependency Setup

**Files:**
- Modify: `requirements.txt`

**Interfaces:**
- Produces: Installed and verified `customtkinter` and `dnspython` in the Python environment.

- [ ] **Step 1: Update requirements.txt**
Add `customtkinter>=5.2.0` to `requirements.txt`.

- [ ] **Step 2: Install dependencies**
Run: `pip install -r requirements.txt`
Expected: Successfully installed `customtkinter`.

- [ ] **Step 3: Verify import in Python**
Run: `python -c "import customtkinter; print(customtkinter.__version__)"`
Expected: Prints CustomTkinter version without error.

---

### Task 2: Core Engine Decoupling (`smtp_core.py`)

**Files:**
- Create: `smtp_core.py`
- Test: `test_smtp_core.py`

**Interfaces:**
- Produces:
  - `class AuditStatus(Enum)`: `IDLE`, `RUNNING`, `VULNERABLE`, `SECURE_AUTH_REQUIRED`, `SECURE_RELAY_DENIED`, `ERROR`
  - `class SMTPTester(host, port, timeout, log_callback, abort_event)`
  - `def run_audit(p1_sender, p2_sender, p2_name, recipient, subject, body, helo_host) -> AuditStatus`

- [ ] **Step 1: Write test_smtp_core.py**
Create a unit test validating status enum values and instantiation of `SMTPTester` with a mock callback.

- [ ] **Step 2: Run test to verify it fails**
Run: `python test_smtp_core.py`
Expected: Fails with `ModuleNotFoundError: No module named 'smtp_core'`.

- [ ] **Step 3: Implement smtp_core.py**
Implement `AuditStatus`, `SMTPTester`, and full SMTP conversation handling with streaming callbacks.

- [ ] **Step 4: Run test to verify it passes**
Run: `python test_smtp_core.py`
Expected: PASS.

---

### Task 3: Adapt CLI (`smtp-spoof.py`) to Use Core Engine

**Files:**
- Modify: `smtp-spoof.py`

**Interfaces:**
- Consumes: `smtp_core.SMTPTester`, `smtp_core.AuditStatus`
- Produces: Preserved CLI arguments and interactive prompts delegating to `SMTPTester`.

- [ ] **Step 1: Refactor smtp-spoof.py**
Replace inline socket logic in `smtp-spoof.py` with calls to `smtp_core.SMTPTester` using a console-printing callback.

- [ ] **Step 2: Verify syntax & CLI options**
Run: `python -m py_compile smtp-spoof.py` and `python smtp-spoof.py --help`
Expected: Success with code 0.

- [ ] **Step 3: Verify connection handling via CLI**
Run: `python smtp-spoof.py --host 127.0.0.1 --port 64321 --timeout 1 --p1 t@t.local --p2 e@t.local --rcpt r@t.local --body "Test"`
Expected: Clean timeout message with no unhandled exceptions.

---

### Task 4: Implement Modern GUI Dashboard (`gui.py`)

**Files:**
- Create: `gui.py`

**Interfaces:**
- Consumes: `smtp_core.SMTPTester`, `smtp_core.AuditStatus`
- Produces: Executable desktop application with:
  - Left panel: Presets, connection settings, P1/P2 sender identities, message payload, Run/Abort buttons.
  - Right panel: Dynamic status badge, live terminal log, log export button.

- [ ] **Step 1: Implement gui.py**
Construct `customtkinter` layout, thread-safe queue polling (`after(50)`), preset loading logic, and background thread execution.

- [ ] **Step 2: Verify syntax compilation**
Run: `python -m py_compile gui.py`
Expected: Code 0.

- [ ] **Step 3: Smoke test GUI launch**
Run a non-blocking launch check to verify window creation, title, and initial widget states without crashing.

---

### Task 5: Final Verification & Documentation

**Files:**
- Modify: `README.md` (or user guide if needed)

- [ ] **Step 1: Verify all files compile cleanly**
Run: `python -m py_compile smtp_core.py smtp-spoof.py gui.py`

- [ ] **Step 2: Clean up scratch test files**
Remove `test_smtp_core.py` once tests pass.

- [ ] **Step 3: Present final deliverables to user**
Provide instructions for running both CLI and GUI.
