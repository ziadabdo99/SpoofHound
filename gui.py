"""
gui.py - Modern CustomTkinter GUI for SpoofHound: Internal SMTP Relay & P1/P2 Security Audit Tool.

Features:
- Dark mode responsive interface.
- Preset profiles for common audit scenarios.
- Granular control over P1 (Envelope) and P2 (MIME Display) headers.
- Real-time streaming terminal log with export capabilities.
- Dynamic color-coded security posture status badges.
- Thread-safe architecture with non-blocking queue polling and abort support.
"""

import os
import queue
import threading
from datetime import datetime
from typing import Optional

import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk

from smtp_core import SMTPTester, AuditStatus

# Configure CustomTkinter Appearance
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

STATUS_CONFIG = {
    AuditStatus.IDLE: {
        "text": "● READY",
        "fg_color": "#21262d",
        "border_color": "#30363d",
        "text_color": "#8b949e",
        "desc": "Configure audit parameters on the left and click 'Start Audit' to test.",
    },
    AuditStatus.RUNNING: {
        "text": "⟳ AUDIT IN PROGRESS...",
        "fg_color": "#0d2b45",
        "border_color": "#1f6feb",
        "text_color": "#58a6ff",
        "desc": "Executing SMTP protocol exchange and assessing connector access controls...",
    },
    AuditStatus.VULNERABLE: {
        "text": "⚠ VULNERABLE: Anonymous Relay Accepted",
        "fg_color": "#490202",
        "border_color": "#da3633",
        "text_color": "#ff7b72",
        "desc": "CRITICAL: The server accepted anonymous internal message relaying without authentication!",
    },
    AuditStatus.SECURE_AUTH_REQUIRED: {
        "text": "✔ SECURE: Authentication Required (530)",
        "fg_color": "#042c11",
        "border_color": "#238636",
        "text_color": "#3fb950",
        "desc": "PROTECTED: Server rejected anonymous envelope sender with 530 Authentication Required.",
    },
    AuditStatus.SECURE_RELAY_DENIED: {
        "text": "✔ PROTECTED: Relay Access Denied (550)",
        "fg_color": "#042c11",
        "border_color": "#238636",
        "text_color": "#3fb950",
        "desc": "PROTECTED: Server rejected recipient relay attempt (550/554 Relay Access Denied).",
    },
    AuditStatus.ERROR: {
        "text": "✖ ERROR: Network / Connection Failed",
        "fg_color": "#3b2300",
        "border_color": "#d29922",
        "text_color": "#e3b341",
        "desc": "ERROR: Unable to complete audit sequence due to network or configuration error.",
    },
}

PRESETS = {
    "Custom / Manual": None,
    "Internal Anonymous Relay Test": {
        "p1": "scanner@internal.domain",
        "p2": "scanner@internal.domain",
        "p2_name": "Internal Vulnerability Scanner",
        "subject": "Internal SMTP Relay Security Audit Test",
        "body": "This is an automated security test verifying whether internal anonymous SMTP relaying is permitted by the connector.",
    },
    "P1/P2 Disparity Audit": {
        "p1": "external-audit@external-auditor.com",
        "p2": "ceo@internal.domain",
        "p2_name": "Chief Executive Officer",
        "subject": "URGENT: Executive Security Notification (P1/P2 Disparity Test)",
        "body": "Security audit test assessing P1 (envelope sender) vs P2 (MIME display header) disparity handling on internal connectors.",
    },
}


class SMTPAuditApp(ctk.CTk):
    """Main Desktop GUI Application for SMTP Relay & P1/P2 Security Audit."""

    def __init__(self):
        super().__init__()

        self.title("SpoofHound - Internal SMTP Relay & P1/P2 Security Audit Tool")
        self.geometry("1100x740")
        self.minsize(900, 600)

        # Threading and Communication State
        self.log_queue: queue.Queue = queue.Queue()
        self.abort_event: Optional[threading.Event] = None
        self.worker_thread: Optional[threading.Thread] = None
        self.is_running: bool = False

        self._init_layout()
        self._init_queue_polling()

        self.protocol("WM_DELETE_WINDOW", self._on_window_close)

    def _init_layout(self):
        """Construct the split layout: form on left, status & live log on right."""
        self.grid_columnconfigure(0, weight=0, minsize=420)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # =========================================================================
        # Left Column: Configuration Form (Scrollable Frame)
        # =========================================================================
        self.left_panel = ctk.CTkScrollableFrame(
            self,
            label_text="Audit Configuration",
            label_font=ctk.CTkFont(size=14, weight="bold"),
            corner_radius=10,
        )
        self.left_panel.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=12)
        self.left_panel.grid_columnconfigure(0, weight=1)

        # Section: Preset Selector
        self._build_section_header(self.left_panel, "Preset Profiles")
        self.preset_menu = ctk.CTkOptionMenu(
            self.left_panel,
            values=list(PRESETS.keys()),
            command=self._on_preset_selected,
            dynamic_resizing=False,
        )
        self.preset_menu.grid(row=1, column=0, sticky="ew", padx=10, pady=(2, 10))

        # Section: Target Server
        self._build_section_header(self.left_panel, "Target SMTP Server")

        self.host_label = ctk.CTkLabel(self.left_panel, text="Relay Host / IP Address:", anchor="w")
        self.host_label.grid(row=3, column=0, sticky="w", padx=10, pady=(2, 0))
        self.host_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. 192.168.1.25 or mail.internal.local",
        )
        self.host_entry.grid(row=4, column=0, sticky="ew", padx=10, pady=(2, 6))

        # Port and Timeout Sub-frame
        target_subframe = ctk.CTkFrame(self.left_panel, fg_color="transparent")
        target_subframe.grid(row=5, column=0, sticky="ew", padx=10, pady=(0, 10))
        target_subframe.grid_columnconfigure(0, weight=1)
        target_subframe.grid_columnconfigure(1, weight=1)

        port_label = ctk.CTkLabel(target_subframe, text="Port:", anchor="w")
        port_label.grid(row=0, column=0, sticky="w", padx=(0, 4), pady=(0, 2))
        self.port_entry = ctk.CTkEntry(target_subframe)
        self.port_entry.insert(0, "25")
        self.port_entry.grid(row=1, column=0, sticky="ew", padx=(0, 4), pady=0)

        timeout_label = ctk.CTkLabel(target_subframe, text="Timeout (sec):", anchor="w")
        timeout_label.grid(row=0, column=1, sticky="w", padx=(4, 0), pady=(0, 2))
        self.timeout_entry = ctk.CTkEntry(target_subframe)
        self.timeout_entry.insert(0, "15")
        self.timeout_entry.grid(row=1, column=1, sticky="ew", padx=(4, 0), pady=0)

        # Section: Sender Identities
        self._build_section_header(self.left_panel, "Sender Identities (P1 vs P2)")

        p1_label = ctk.CTkLabel(self.left_panel, text="P1 Envelope Sender (MAIL FROM):", anchor="w")
        p1_label.grid(row=7, column=0, sticky="w", padx=10, pady=(2, 0))
        self.p1_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. scanner@internal.domain",
        )
        self.p1_entry.grid(row=8, column=0, sticky="ew", padx=10, pady=(2, 6))

        p2_label = ctk.CTkLabel(self.left_panel, text="P2 Header Sender (From: address):", anchor="w")
        p2_label.grid(row=9, column=0, sticky="w", padx=10, pady=(2, 0))
        self.p2_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. executive@internal.domain",
        )
        self.p2_entry.grid(row=10, column=0, sticky="ew", padx=10, pady=(2, 6))

        p2_name_label = ctk.CTkLabel(self.left_panel, text="P2 Display Name (From: 'Name'):", anchor="w")
        p2_name_label.grid(row=11, column=0, sticky="w", padx=10, pady=(2, 0))
        self.p2_name_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. Chief Executive Officer",
        )
        self.p2_name_entry.grid(row=12, column=0, sticky="ew", padx=10, pady=(2, 10))

        # Section: Recipient & Content
        self._build_section_header(self.left_panel, "Recipient & Message Payload")

        rcpt_label = ctk.CTkLabel(self.left_panel, text="Recipient Address (RCPT TO):", anchor="w")
        rcpt_label.grid(row=14, column=0, sticky="w", padx=10, pady=(2, 0))
        self.rcpt_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. target.user@internal.domain",
        )
        self.rcpt_entry.grid(row=15, column=0, sticky="ew", padx=10, pady=(2, 6))

        subject_label = ctk.CTkLabel(self.left_panel, text="Email Subject:", anchor="w")
        subject_label.grid(row=16, column=0, sticky="w", padx=10, pady=(2, 0))
        self.subject_entry = ctk.CTkEntry(self.left_panel)
        self.subject_entry.insert(0, "Internal SMTP Security Audit Notification")
        self.subject_entry.grid(row=17, column=0, sticky="ew", padx=10, pady=(2, 6))

        body_label = ctk.CTkLabel(self.left_panel, text="Message Body:", anchor="w")
        body_label.grid(row=18, column=0, sticky="w", padx=10, pady=(2, 0))
        self.body_box = ctk.CTkTextbox(self.left_panel, height=110)
        self.body_box.insert(
            "1.0",
            "This is an authorized internal security audit message testing SMTP relay and spoofing posture.",
        )
        self.body_box.grid(row=19, column=0, sticky="ew", padx=10, pady=(2, 12))

        # Section: Action Controls
        self.btn_start = ctk.CTkButton(
            self.left_panel,
            text="▶  Start Audit",
            fg_color="#1f6feb",
            hover_color="#1158c7",
            font=ctk.CTkFont(size=13, weight="bold"),
            height=36,
            command=self.start_audit,
        )
        self.btn_start.grid(row=20, column=0, sticky="ew", padx=10, pady=(2, 6))

        actions_subframe = ctk.CTkFrame(self.left_panel, fg_color="transparent")
        actions_subframe.grid(row=21, column=0, sticky="ew", padx=10, pady=(0, 10))
        actions_subframe.grid_columnconfigure(0, weight=1)
        actions_subframe.grid_columnconfigure(1, weight=1)

        self.btn_abort = ctk.CTkButton(
            actions_subframe,
            text="⏹  Abort",
            fg_color="#da3633",
            hover_color="#a82824",
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled",
            height=32,
            command=self.abort_audit,
        )
        self.btn_abort.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=0)

        self.btn_clear = ctk.CTkButton(
            actions_subframe,
            text="Clear Inputs",
            fg_color="transparent",
            border_width=1,
            hover_color="#21262d",
            font=ctk.CTkFont(size=12),
            height=32,
            command=self.clear_inputs,
        )
        self.btn_clear.grid(row=0, column=1, sticky="ew", padx=(4, 0), pady=0)

        # Author Signature Footer
        author_label = ctk.CTkLabel(
            self.left_panel,
            text="Developed by Ziad Abdo (@ziadabdo99)",
            font=ctk.CTkFont(size=11),
            text_color="#8b949e",
        )
        author_label.grid(row=22, column=0, sticky="ew", padx=10, pady=(8, 12))

        # =========================================================================
        # Right Column: Dynamic Status Card & Terminal Log
        # =========================================================================
        self.right_panel = ctk.CTkFrame(self, corner_radius=10)
        self.right_panel.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=12)
        self.right_panel.grid_columnconfigure(0, weight=1)
        self.right_panel.grid_rowconfigure(2, weight=1)

        # Dynamic Status Badge Card
        self.status_card = ctk.CTkFrame(
            self.right_panel,
            corner_radius=8,
            border_width=1,
            fg_color=STATUS_CONFIG[AuditStatus.IDLE]["fg_color"],
            border_color=STATUS_CONFIG[AuditStatus.IDLE]["border_color"],
        )
        self.status_card.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 8))
        self.status_card.grid_columnconfigure(0, weight=1)

        self.status_badge = ctk.CTkLabel(
            self.status_card,
            text=STATUS_CONFIG[AuditStatus.IDLE]["text"],
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=STATUS_CONFIG[AuditStatus.IDLE]["text_color"],
            anchor="w",
        )
        self.status_badge.grid(row=0, column=0, sticky="w", padx=14, pady=(10, 2))

        self.status_desc = ctk.CTkLabel(
            self.status_card,
            text=STATUS_CONFIG[AuditStatus.IDLE]["desc"],
            font=ctk.CTkFont(size=12),
            text_color="#c9d1d9",
            anchor="w",
            wraplength=600,
            justify="left",
        )
        self.status_desc.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 10))

        # Terminal Log Header
        terminal_header = ctk.CTkFrame(self.right_panel, fg_color="transparent")
        terminal_header.grid(row=1, column=0, sticky="ew", padx=12, pady=(4, 4))
        terminal_header.grid_columnconfigure(0, weight=1)

        terminal_title = ctk.CTkLabel(
            terminal_header,
            text="Live Protocol & Security Audit Log",
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        terminal_title.grid(row=0, column=0, sticky="w")

        # Live Monospaced Terminal Output
        self.log_box = ctk.CTkTextbox(
            self.right_panel,
            font=ctk.CTkFont(family="Consolas", size=12),
            wrap="none",
            corner_radius=6,
        )
        self.log_box.grid(row=2, column=0, sticky="nsew", padx=12, pady=(0, 8))
        self.log_box.configure(state="disabled")

        # Terminal Action Footer
        terminal_footer = ctk.CTkFrame(self.right_panel, fg_color="transparent")
        terminal_footer.grid(row=3, column=0, sticky="ew", padx=12, pady=(0, 12))
        terminal_footer.grid_columnconfigure(0, weight=1)

        self.session_info_label = ctk.CTkLabel(
            terminal_footer,
            text="Ready. Select preset or enter host to start.",
            font=ctk.CTkFont(size=11),
            text_color="#8b949e",
            anchor="w",
        )
        self.session_info_label.grid(row=0, column=0, sticky="w")

        btn_footer_subframe = ctk.CTkFrame(terminal_footer, fg_color="transparent")
        btn_footer_subframe.grid(row=0, column=1, sticky="e")

        self.btn_export = ctk.CTkButton(
            btn_footer_subframe,
            text="Export Log...",
            width=100,
            height=28,
            font=ctk.CTkFont(size=11),
            command=self.export_log,
        )
        self.btn_export.pack(side="left", padx=(0, 6))

        self.btn_clear_log = ctk.CTkButton(
            btn_footer_subframe,
            text="Clear Log",
            width=80,
            height=28,
            fg_color="transparent",
            border_width=1,
            hover_color="#21262d",
            font=ctk.CTkFont(size=11),
            command=self.clear_log,
        )
        self.btn_clear_log.pack(side="left")

    def _build_section_header(self, parent, text: str):
        """Helper to render a subtle section divider header."""
        header = ctk.CTkLabel(
            parent,
            text=text.upper(),
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#8b949e",
            anchor="w",
        )
        row = parent.grid_size()[1]
        header.grid(row=row, column=0, sticky="w", padx=10, pady=(12, 2))

    def _on_preset_selected(self, choice: str):
        """Pre-populate fields according to the selected audit profile."""
        data = PRESETS.get(choice)
        if not data:
            return

        self.p1_entry.delete(0, "end")
        self.p1_entry.insert(0, data["p1"])

        self.p2_entry.delete(0, "end")
        self.p2_entry.insert(0, data["p2"])

        self.p2_name_entry.delete(0, "end")
        self.p2_name_entry.insert(0, data["p2_name"])

        self.subject_entry.delete(0, "end")
        self.subject_entry.insert(0, data["subject"])

        self.body_box.delete("1.0", "end")
        self.body_box.insert("1.0", data["body"])

        self._append_log_direct(f"[*] Applied preset: '{choice}'\n")

    def clear_inputs(self):
        """Reset input fields to clean default state."""
        self.preset_menu.set("Custom / Manual")
        self.host_entry.delete(0, "end")
        self.port_entry.delete(0, "end")
        self.port_entry.insert(0, "25")
        self.timeout_entry.delete(0, "end")
        self.timeout_entry.insert(0, "15")
        self.p1_entry.delete(0, "end")
        self.p2_entry.delete(0, "end")
        self.p2_name_entry.delete(0, "end")
        self.rcpt_entry.delete(0, "end")
        self.subject_entry.delete(0, "end")
        self.subject_entry.insert(0, "Internal SMTP Security Audit Notification")
        self.body_box.delete("1.0", "end")
        self.body_box.insert(
            "1.0",
            "This is an authorized internal security audit message testing SMTP relay and spoofing posture.",
        )
        self.update_status(AuditStatus.IDLE)
        self.session_info_label.configure(text="Inputs cleared. Ready.")

    def update_status(self, status: AuditStatus):
        """Update the status badge card styling and description."""
        config = STATUS_CONFIG.get(status, STATUS_CONFIG[AuditStatus.IDLE])
        self.status_card.configure(
            fg_color=config["fg_color"],
            border_color=config["border_color"],
        )
        self.status_badge.configure(
            text=config["text"],
            text_color=config["text_color"],
        )
        self.status_desc.configure(text=config["desc"])

    def _append_log_direct(self, text: str):
        """Internal helper to safely append a line to the terminal log box."""
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def clear_log(self):
        """Clear all contents from the terminal log."""
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def export_log(self):
        """Prompt user for destination and export terminal output to file."""
        log_content = self.log_box.get("1.0", "end").strip()
        if not log_content:
            messagebox.showinfo("Export Log", "Log is currently empty. Nothing to export.")
            return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_filename = f"smtp_audit_{timestamp}.log"

        file_path = filedialog.asksaveasfilename(
            parent=self,
            title="Save Audit Log",
            defaultextension=".log",
            initialfile=default_filename,
            filetypes=[
                ("Log Files (*.log)", "*.log"),
                ("Text Files (*.txt)", "*.txt"),
                ("All Files (*.*)", "*.*"),
            ],
        )
        if file_path:
            try:
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(log_content + "\n")
                messagebox.showinfo("Export Successful", f"Log successfully exported to:\n{file_path}")
            except Exception as e:
                messagebox.showerror("Export Failed", f"Could not save log file:\n{e}")

    def start_audit(self):
        """Validate input parameters and spawn background audit thread."""
        host = self.host_entry.get().strip()
        if not host:
            messagebox.showwarning("Validation Error", "Target SMTP Host / IP is required.")
            self.host_entry.focus_set()
            return

        port_str = self.port_entry.get().strip()
        try:
            port = int(port_str)
            if not (1 <= port <= 65535):
                raise ValueError()
        except ValueError:
            messagebox.showwarning("Validation Error", "Port must be an integer between 1 and 65535.")
            self.port_entry.focus_set()
            return

        timeout_str = self.timeout_entry.get().strip()
        try:
            timeout = int(timeout_str)
            if timeout <= 0:
                raise ValueError()
        except ValueError:
            messagebox.showwarning("Validation Error", "Timeout must be a positive integer.")
            self.timeout_entry.focus_set()
            return

        p1_sender = self.p1_entry.get().strip()
        if not p1_sender:
            messagebox.showwarning("Validation Error", "P1 Envelope Sender (MAIL FROM) is required.")
            self.p1_entry.focus_set()
            return

        recipient = self.rcpt_entry.get().strip()
        if not recipient:
            messagebox.showwarning("Validation Error", "Recipient Address (RCPT TO) is required.")
            self.rcpt_entry.focus_set()
            return

        p2_sender = self.p2_entry.get().strip() or p1_sender
        p2_name = self.p2_name_entry.get().strip()
        subject = self.subject_entry.get().strip() or "Internal Security Audit Test"
        body = self.body_box.get("1.0", "end").strip()

        # Update UI state for running audit
        self.is_running = True
        self.btn_start.configure(state="disabled")
        self.btn_clear.configure(state="disabled")
        self.preset_menu.configure(state="disabled")
        self.btn_abort.configure(state="normal")
        self.update_status(AuditStatus.RUNNING)
        self.session_info_label.configure(text=f"Auditing target {host}:{port}...")

        self.abort_event = threading.Event()

        self._append_log_direct(
            f"\n{'=' * 65}\n"
            f"[{datetime.now().strftime('%H:%M:%S')}] INITIATING AUDIT -> {host}:{port}\n"
            f"{'=' * 65}\n"
        )

        self.worker_thread = threading.Thread(
            target=self._audit_worker,
            args=(host, port, timeout, p1_sender, p2_sender, p2_name, recipient, subject, body),
            daemon=True,
        )
        self.worker_thread.start()

    def abort_audit(self):
        """Signal abort event to interrupt running audit."""
        if self.abort_event and not self.abort_event.is_set():
            self.abort_event.set()
            self._append_log_direct(
                f"[{datetime.now().strftime('%H:%M:%S')}] [!] Abort requested by user. Terminating socket...\n"
            )
            self.btn_abort.configure(state="disabled")

    def _audit_worker(
        self,
        host: str,
        port: int,
        timeout: int,
        p1: str,
        p2: str,
        p2_name: str,
        rcpt: str,
        subject: str,
        body: str,
    ):
        """Worker thread executing the SMTP audit logic via SMTPTester."""
        def log_callback(level: str, message: str, status: Optional[AuditStatus] = None):
            self.log_queue.put(("LOG", level, message, status))

        tester = SMTPTester(
            host=host,
            port=port,
            timeout=timeout,
            log_callback=log_callback,
            abort_event=self.abort_event,
        )

        final_status = AuditStatus.ERROR
        try:
            final_status = tester.run_audit(
                p1_sender=p1,
                p2_sender=p2,
                p2_name=p2_name,
                recipient=rcpt,
                subject=subject,
                body=body,
            )
        except Exception as e:
            log_callback("ERROR", f"Unexpected error in audit runner: {e}", AuditStatus.ERROR)
            final_status = AuditStatus.ERROR
        finally:
            self.log_queue.put(("FINISHED", final_status))

    def _init_queue_polling(self):
        """Register the periodic 50ms queue check callback on the Tk event loop."""
        self.after(50, self._process_queue)

    def _process_queue(self):
        """Drain events from the background thread and update GUI safely."""
        try:
            while True:
                item = self.log_queue.get_nowait()
                msg_type = item[0]

                if msg_type == "LOG":
                    _, level, message, status = item
                    timestamp = datetime.now().strftime("%H:%M:%S")

                    if level == "SEND":
                        formatted = f"[{timestamp}] >> {message}\n"
                    elif level == "RECV":
                        formatted = f"[{timestamp}] << {message}\n"
                    elif level == "ALERT":
                        formatted = f"[{timestamp}] [!] {message}\n"
                    elif level == "WARN":
                        formatted = f"[{timestamp}] [?] {message}\n"
                    elif level == "ERROR":
                        formatted = f"[{timestamp}] [-] {message}\n"
                    elif message.startswith("="):
                        formatted = f"{message}\n"
                    else:
                        formatted = f"[{timestamp}] [*] {message}\n"

                    self._append_log_direct(formatted)

                    if status and status != AuditStatus.RUNNING:
                        self.update_status(status)

                elif msg_type == "FINISHED":
                    _, final_status = item
                    self.is_running = False
                    self.update_status(final_status)
                    self.btn_start.configure(state="normal")
                    self.btn_clear.configure(state="normal")
                    self.preset_menu.configure(state="normal")
                    self.btn_abort.configure(state="disabled")
                    self.session_info_label.configure(
                        text=f"Audit completed: {final_status.value}."
                    )
                    self._append_log_direct(
                        f"[{datetime.now().strftime('%H:%M:%S')}] AUDIT SEQUENCE COMPLETED -> {final_status.value}\n\n"
                    )

        except queue.Empty:
            pass
        finally:
            # Re-schedule polling loop
            self.after(50, self._process_queue)

    def _on_window_close(self):
        """Clean shutdown handler ensuring background worker is terminated."""
        if self.is_running and self.abort_event:
            self.abort_event.set()
        self.destroy()


def main():
    """Launch the CustomTkinter GUI application."""
    app = SMTPAuditApp()
    app.mainloop()


if __name__ == "__main__":
    main()
