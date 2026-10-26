"""
gui.py - Modern Cybersecurity Console for SpoofHound.
Internal SMTP Relay & P1/P2 Security Audit Tool.

A professional SOC-grade diagnostic interface featuring:
- Obsidian & Midnight Slate cybersecurity color palette.
- App header with real-time target status and engine telemetry.
- Dynamic P1 vs P2 Disparity Visualizer with real-time risk assessment.
- Filterable, syntax-colorized protocol terminal (Raw, SMTP Exchanges, Findings).
- Executive security posture telemetry banner with tactical remediation guidance.
- Thread-safe background execution with graceful abort and socket teardown.
- Quick copy to clipboard, structured report export, and presets.
"""

import os
import queue
import threading
import time
from datetime import datetime
from typing import List, Optional, Tuple

import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
from PIL import Image, ImageTk

from smtp_core import SMTPTester, AuditStatus

# =============================================================================
# Asset Paths & Application Branding
# =============================================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.join(BASE_DIR, "assets")
LOGO_PNG_PATH = os.path.join(ASSETS_DIR, "image.png")
ICON_ICO_PATH = os.path.join(ASSETS_DIR, "icon.ico")

# =============================================================================
# CustomTkinter Global Appearance & Design System
# =============================================================================
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

THEME = {
    "bg_canvas": "#070A0F",         # Deep obsidian void
    "header_bg": "#0D131F",         # Top brand banner
    "card_bg": "#101726",           # Elevated surface
    "card_border": "#1E2A3F",       # Crisp structural border
    "card_inner": "#0B101C",        # Inset surfaces & textboxes
    "inner_border": "#192437",      # Inner input border
    "accent_blue": "#0284C7",       # Primary CTA blue
    "accent_blue_hover": "#0369A1", # CTA hover blue
    "accent_cyan": "#38BDF8",       # Electric cyan highlight
    "accent_red": "#DC2626",        # Abort red
    "accent_red_hover": "#B91C1C",  # Abort hover red
    "text_bright": "#F8FAFC",       # High contrast headers
    "text_primary": "#E2E8F0",      # Primary content
    "text_secondary": "#94A3B8",    # Muted labels
    "text_dim": "#64748B",          # Placeholders & timestamps
    "terminal_bg": "#06090E",       # Raw console background
}

STATUS_CONFIG = {
    AuditStatus.IDLE: {
        "badge": "● READY FOR AUDIT",
        "icon": "●",
        "fg_color": "#0F172A",
        "border_color": "#1E293B",
        "text_color": "#94A3B8",
        "summary": "Connector Posture Evaluator Idle",
        "desc": "Select an audit scenario preset or configure target parameters on the left, then click 'Start Security Audit'.",
        "remediation": "Awaiting initial test execution.",
    },
    AuditStatus.RUNNING: {
        "badge": "⟳ AUDIT IN PROGRESS",
        "icon": "⚡",
        "fg_color": "#0C2340",
        "border_color": "#0284C7",
        "text_color": "#38BDF8",
        "summary": "Executing SMTP Protocol Diagnostic Flow",
        "desc": "Probing target connector, testing EHLO banner capabilities, and assessing sender/recipient relay permissions...",
        "remediation": "Live test active. Socket operations monitored.",
    },
    AuditStatus.VULNERABLE: {
        "badge": "🚨 CRITICAL: ANONYMOUS RELAY ACCEPTED",
        "icon": "🚨",
        "fg_color": "#380D12",
        "border_color": "#991B1B",
        "text_color": "#F87171",
        "summary": "High Risk: Anonymous Relay Permitted by Connector",
        "desc": "CRITICAL FINDING: The target SMTP connector accepted and queued an unauthenticated message for delivery.",
        "remediation": "Remediation: Remove 'ms-Exch-SMTP-Accept-Any-Sender' / anonymous relay permissions on Receive Connectors; enforce TLS and mandatory authentication.",
    },
    AuditStatus.SECURE_AUTH_REQUIRED: {
        "badge": "🛡️ PROTECTED: AUTHENTICATION REQUIRED (530)",
        "icon": "🛡️",
        "fg_color": "#062817",
        "border_color": "#065F46",
        "text_color": "#34D399",
        "summary": "Secure: Connector Enforces Authentication",
        "desc": "SECURE: Target rejected anonymous MAIL FROM attempt with '530 5.7.57 Must issue STARTTLS / Authentication Required'.",
        "remediation": "Expected Behavior: Anonymous relaying is blocked at the transport layer for this sender.",
    },
    AuditStatus.SECURE_RELAY_DENIED: {
        "badge": "🛡️ PROTECTED: RELAY ACCESS DENIED (550)",
        "icon": "🛡️",
        "fg_color": "#062817",
        "border_color": "#065F46",
        "text_color": "#34D399",
        "summary": "Protected: Recipient Relaying Blocked",
        "desc": "PROTECTED: Server rejected recipient relay attempt with '550/554 Relay Access Denied' (RCPT TO rejected).",
        "remediation": "Expected Behavior: Server does not allow unauthorized relaying to non-local or untrusted domains.",
    },
    AuditStatus.ERROR: {
        "badge": "⚠ AUDIT FAILED / NETWORK ERROR",
        "icon": "⚠",
        "fg_color": "#2A1804",
        "border_color": "#92400E",
        "text_color": "#FBBF24",
        "summary": "Connection or Configuration Failure",
        "desc": "ERROR: Unable to complete test sequence. Target was unreachable, timed out, or connection was reset.",
        "remediation": "Check host IP, firewall ACLs, routing, and ensure SMTP service is listening on the designated port.",
    },
}

PRESETS = {
    "Custom / Manual Configuration": None,
    "Internal Anonymous Relay Audit (Standard)": {
        "p1": "scanner@internal.domain",
        "p2": "scanner@internal.domain",
        "p2_name": "Internal Vulnerability Scanner",
        "subject": "Security Audit: Internal Anonymous Relay Test",
        "body": "This is an authorized automated security audit verifying whether internal anonymous SMTP relaying is permitted by the connector.",
    },
    "P1/P2 Disparity Audit (Executive Spoofing Simulation)": {
        "p1": "auditor-test@external-auditor.com",
        "p2": "ceo@internal.domain",
        "p2_name": "Chief Executive Officer",
        "subject": "URGENT: Executive Security Notification (P1/P2 Disparity Test)",
        "body": "Security audit test assessing P1 (envelope sender) vs P2 (MIME display header) disparity handling on internal connectors.",
    },
    "Helpdesk / Service Account Impersonation": {
        "p1": "anonymous-check@internal.domain",
        "p2": "it-support@internal.domain",
        "p2_name": "IT Service Desk Support",
        "subject": "Mandatory Password Synchronization Notice (Audit Test)",
        "body": "Diagnostic payload verifying MUA rendering of internal service desk identities sent across unauthenticated connectors.",
    },
}


class SMTPAuditApp(ctk.CTk):
    """Modern Desktop GUI Application for SMTP Relay & P1/P2 Security Audit."""

    def __init__(self):
        super().__init__()

        self.title("SpoofHound - Internal SMTP Relay & P1/P2 Security Audit Console")
        self.geometry("1180x800")
        self.minsize(980, 680)
        self.configure(fg_color=THEME["bg_canvas"])

        # Threading and Communication State
        self.log_queue: queue.Queue = queue.Queue()
        self.abort_event: Optional[threading.Event] = None
        self.worker_thread: Optional[threading.Thread] = None
        self.is_running: bool = False
        self.audit_start_time: float = 0.0

        # In-memory structured log history for live filtering:
        # Tuple of: (category: str, raw_line: str, tag: str)
        # Categories: 'ALL', 'SMTP', 'FINDINGS'
        self.raw_log_history: List[Tuple[str, str, str]] = []
        self.current_filter_category: str = "ALL"
        self.auto_scroll: bool = True

        self._load_assets()
        self._init_layout()
        self._init_queue_polling()

        self.protocol("WM_DELETE_WINDOW", self._on_window_close)

    def _load_assets(self):
        """Load and configure application branding assets (window icon and logo)."""
        self.logo_header_img: Optional[ctk.CTkImage] = None
        self.logo_guide_img: Optional[ctk.CTkImage] = None
        self.app_icon_photo: Optional[ImageTk.PhotoImage] = None

        if os.path.exists(LOGO_PNG_PATH):
            try:
                pil_img = Image.open(LOGO_PNG_PATH)

                # 1. Setup Window Icon (.ico for Windows titlebar/taskbar, PhotoImage for cross-platform)
                if not os.path.exists(ICON_ICO_PATH):
                    try:
                        pil_img.save(
                            ICON_ICO_PATH,
                            format="ICO",
                            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
                        )
                    except Exception:
                        pass

                if os.path.exists(ICON_ICO_PATH):
                    try:
                        self.iconbitmap(ICON_ICO_PATH)
                    except Exception:
                        pass

                try:
                    icon_resized = pil_img.resize((32, 32), Image.Resampling.LANCZOS)
                    self.app_icon_photo = ImageTk.PhotoImage(icon_resized)
                    self.iconphoto(False, self.app_icon_photo)
                except Exception:
                    pass

                # 2. CTkImage for Header Navbar (36x36)
                self.logo_header_img = ctk.CTkImage(
                    light_image=pil_img,
                    dark_image=pil_img,
                    size=(36, 36),
                )

                # 3. CTkImage for Guide / About Dialog (64x64)
                self.logo_guide_img = ctk.CTkImage(
                    light_image=pil_img,
                    dark_image=pil_img,
                    size=(64, 64),
                )
            except Exception as e:
                print(f"[!] Warning: Failed to load application branding assets: {e}")

    def _init_layout(self):
        """Construct the top navbar, split panels, and status telemetry."""
        self.grid_columnconfigure(0, weight=0, minsize=460)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=0)  # Top Brand Header
        self.grid_rowconfigure(1, weight=1)  # Main Workspace split

        # =========================================================================
        # TOP HEADER: Security Console Brand & Telemetry Bar
        # =========================================================================
        self.header_frame = ctk.CTkFrame(
            self,
            fg_color=THEME["header_bg"],
            corner_radius=0,
            border_width=1,
            border_color=THEME["card_border"],
            height=58,
        )
        self.header_frame.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.header_frame.grid_columnconfigure(1, weight=1)

        # Brand Emblem & Title
        title_box = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        title_box.grid(row=0, column=0, sticky="w", padx=16, pady=8)

        if self.logo_header_img:
            self.header_logo_label = ctk.CTkLabel(
                title_box,
                image=self.logo_header_img,
                text="",
            )
            self.header_logo_label.pack(side="left", padx=(0, 10))

        brand_logo = ctk.CTkLabel(
            title_box,
            text="SPOOFHOUND" if self.logo_header_img else "⚡ SPOOFHOUND",
            font=ctk.CTkFont(family="Segoe UI", size=17, weight="bold"),
            text_color=THEME["accent_cyan"],
        )
        brand_logo.pack(side="left", padx=(0, 8))

        version_badge = ctk.CTkLabel(
            title_box,
            text="v2.0 CONSOLE",
            font=ctk.CTkFont(size=9, weight="bold"),
            fg_color="#1E293B",
            text_color="#94A3B8",
            corner_radius=4,
            padx=6,
            pady=2,
        )
        version_badge.pack(side="left", padx=(0, 12))

        brand_sub = ctk.CTkLabel(
            title_box,
            text="Internal SMTP Relay & P1/P2 Security Audit Tool",
            font=ctk.CTkFont(size=12),
            text_color=THEME["text_secondary"],
        )
        brand_sub.pack(side="left")

        # Header Right Utility Area
        header_actions = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        header_actions.grid(row=0, column=2, sticky="e", padx=16, pady=8)

        self.header_target_pill = ctk.CTkLabel(
            header_actions,
            text="TARGET: NONE",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            fg_color="#131B2B",
            text_color="#94A3B8",
            corner_radius=5,
            padx=10,
            pady=4,
        )
        self.header_target_pill.pack(side="left", padx=(0, 8))

        self.header_status_chip = ctk.CTkLabel(
            header_actions,
            text="● IDLE",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#0F172A",
            text_color="#38BDF8",
            corner_radius=5,
            padx=10,
            pady=4,
        )
        self.header_status_chip.pack(side="left", padx=(0, 8))

        self.btn_guide = ctk.CTkButton(
            header_actions,
            text="ℹ Guide",
            width=68,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            text_color="#E2E8F0",
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._show_guide_modal,
        )
        self.btn_guide.pack(side="left")

        # =========================================================================
        # LEFT PANEL: Audit Configuration Form (Scrollable)
        # =========================================================================
        self.left_panel = ctk.CTkScrollableFrame(
            self,
            fg_color=THEME["card_bg"],
            corner_radius=10,
            border_width=1,
            border_color=THEME["card_border"],
            label_text="  AUDIT PARAMETERS & CONFIGURATION",
            label_font=ctk.CTkFont(size=13, weight="bold"),
            label_text_color=THEME["accent_cyan"],
        )
        self.left_panel.grid(row=1, column=0, sticky="nsew", padx=(12, 6), pady=(10, 12))
        self.left_panel.grid_columnconfigure(0, weight=1)

        # ---------------- Section 1: Presets ----------------
        self._build_card_header(self.left_panel, "1. AUDIT SCENARIO PRESETS")
        self.preset_menu = ctk.CTkOptionMenu(
            self.left_panel,
            values=list(PRESETS.keys()),
            command=self._on_preset_selected,
            dynamic_resizing=False,
            fg_color="#1E293B",
            button_color="#0284C7",
            button_hover_color="#0369A1",
            text_color="#F8FAFC",
            font=ctk.CTkFont(size=12),
            height=34,
        )
        self.preset_menu.grid(row=1, column=0, sticky="ew", padx=12, pady=(2, 10))

        # ---------------- Section 2: Target Connector ----------------
        self._build_card_header(self.left_panel, "2. TARGET SMTP CONNECTOR")

        target_container = ctk.CTkFrame(
            self.left_panel,
            fg_color=THEME["card_inner"],
            border_width=1,
            border_color=THEME["inner_border"],
            corner_radius=8,
        )
        target_container.grid(row=3, column=0, sticky="ew", padx=12, pady=(2, 10))
        target_container.grid_columnconfigure(0, weight=3)
        target_container.grid_columnconfigure(1, weight=1)
        target_container.grid_columnconfigure(2, weight=1)

        host_label = ctk.CTkLabel(
            target_container,
            text="Relay Host / IP Address:",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        host_label.grid(row=0, column=0, sticky="w", padx=10, pady=(8, 2))

        self.host_entry = ctk.CTkEntry(
            target_container,
            placeholder_text="e.g. 192.168.1.25 or mail.domain.local",
            fg_color="#070A0F",
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            font=ctk.CTkFont(family="Consolas", size=12),
            height=32,
        )
        self.host_entry.grid(row=1, column=0, sticky="ew", padx=(10, 4), pady=(0, 10))
        self.host_entry.bind("<KeyRelease>", self._on_target_change)

        port_label = ctk.CTkLabel(
            target_container,
            text="Port:",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        port_label.grid(row=0, column=1, sticky="w", padx=4, pady=(8, 2))

        self.port_entry = ctk.CTkEntry(
            target_container,
            fg_color="#070A0F",
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            font=ctk.CTkFont(family="Consolas", size=12),
            height=32,
        )
        self.port_entry.insert(0, "25")
        self.port_entry.grid(row=1, column=1, sticky="ew", padx=4, pady=(0, 10))
        self.port_entry.bind("<KeyRelease>", self._on_target_change)

        timeout_label = ctk.CTkLabel(
            target_container,
            text="Timeout (s):",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        timeout_label.grid(row=0, column=2, sticky="w", padx=4, pady=(8, 2))

        self.timeout_entry = ctk.CTkEntry(
            target_container,
            fg_color="#070A0F",
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            font=ctk.CTkFont(family="Consolas", size=12),
            height=32,
        )
        self.timeout_entry.insert(0, "15")
        self.timeout_entry.grid(row=1, column=2, sticky="ew", padx=(4, 10), pady=(0, 10))

        # ---------------- Section 3: Sender Identities (P1 vs P2) ----------------
        self._build_card_header(self.left_panel, "3. SENDER IDENTITIES (P1 vs P2 AUDIT)")

        p1_label = ctk.CTkLabel(
            self.left_panel,
            text="P1 Envelope Sender (MAIL FROM - MTA Routing):",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        p1_label.grid(row=5, column=0, sticky="w", padx=12, pady=(2, 1))

        self.p1_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. scanner@internal.domain",
            fg_color=THEME["card_inner"],
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            font=ctk.CTkFont(family="Consolas", size=12),
            height=32,
        )
        self.p1_entry.grid(row=6, column=0, sticky="ew", padx=12, pady=(0, 6))
        self.p1_entry.bind("<KeyRelease>", self._update_disparity_inspector)

        p2_label = ctk.CTkLabel(
            self.left_panel,
            text="P2 Header Sender (From: - MUA Display):",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        p2_label.grid(row=7, column=0, sticky="w", padx=12, pady=(2, 1))

        self.p2_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. ceo@internal.domain",
            fg_color=THEME["card_inner"],
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            font=ctk.CTkFont(family="Consolas", size=12),
            height=32,
        )
        self.p2_entry.grid(row=8, column=0, sticky="ew", padx=12, pady=(0, 6))
        self.p2_entry.bind("<KeyRelease>", self._update_disparity_inspector)

        p2_name_label = ctk.CTkLabel(
            self.left_panel,
            text="P2 Display Name (Friendly Name in From:):",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        p2_name_label.grid(row=9, column=0, sticky="w", padx=12, pady=(2, 1))

        self.p2_name_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. Chief Executive Officer",
            fg_color=THEME["card_inner"],
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            height=32,
        )
        self.p2_name_entry.grid(row=10, column=0, sticky="ew", padx=12, pady=(0, 8))
        self.p2_name_entry.bind("<KeyRelease>", self._update_disparity_inspector)

        # Interactive P1 vs P2 Disparity Indicator Box
        self.disparity_card = ctk.CTkFrame(
            self.left_panel,
            fg_color="#0F172A",
            border_width=1,
            border_color="#1E293B",
            corner_radius=6,
        )
        self.disparity_card.grid(row=11, column=0, sticky="ew", padx=12, pady=(0, 10))
        self.disparity_card.grid_columnconfigure(0, weight=1)

        self.disparity_badge = ctk.CTkLabel(
            self.disparity_card,
            text="⚡ P1/P2 DISPARITY INSPECTOR",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["accent_cyan"],
            anchor="w",
        )
        self.disparity_badge.grid(row=0, column=0, sticky="w", padx=10, pady=(6, 2))

        self.disparity_desc = ctk.CTkLabel(
            self.disparity_card,
            text="Enter P1 and P2 sender addresses to evaluate header disparity.",
            font=ctk.CTkFont(size=11),
            text_color="#94A3B8",
            anchor="w",
            justify="left",
            wraplength=410,
        )
        self.disparity_desc.grid(row=1, column=0, sticky="w", padx=10, pady=(0, 6))

        # ---------------- Section 4: Recipient & Message Payload ----------------
        self._build_card_header(self.left_panel, "4. RECIPIENT & PAYLOAD")

        rcpt_label = ctk.CTkLabel(
            self.left_panel,
            text="Recipient Address (RCPT TO):",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        rcpt_label.grid(row=13, column=0, sticky="w", padx=12, pady=(2, 1))

        self.rcpt_entry = ctk.CTkEntry(
            self.left_panel,
            placeholder_text="e.g. security-audit@internal.domain",
            fg_color=THEME["card_inner"],
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            font=ctk.CTkFont(family="Consolas", size=12),
            height=32,
        )
        self.rcpt_entry.grid(row=14, column=0, sticky="ew", padx=12, pady=(0, 6))

        subject_label = ctk.CTkLabel(
            self.left_panel,
            text="Email Subject:",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        subject_label.grid(row=15, column=0, sticky="w", padx=12, pady=(2, 1))

        self.subject_entry = ctk.CTkEntry(
            self.left_panel,
            fg_color=THEME["card_inner"],
            border_color=THEME["inner_border"],
            text_color=THEME["text_bright"],
            height=32,
        )
        self.subject_entry.insert(0, "Internal SMTP Security Audit Notification")
        self.subject_entry.grid(row=16, column=0, sticky="ew", padx=12, pady=(0, 6))

        body_label = ctk.CTkLabel(
            self.left_panel,
            text="Message Body:",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        body_label.grid(row=17, column=0, sticky="w", padx=12, pady=(2, 1))

        self.body_box = ctk.CTkTextbox(
            self.left_panel,
            height=90,
            fg_color=THEME["card_inner"],
            border_color=THEME["inner_border"],
            border_width=1,
            text_color=THEME["text_primary"],
            font=ctk.CTkFont(size=12),
        )
        self.body_box.insert(
            "1.0",
            "This is an authorized internal security audit message testing SMTP relay and spoofing posture.",
        )
        self.body_box.grid(row=18, column=0, sticky="ew", padx=12, pady=(0, 10))

        # ---------------- Section 5: Action Controls ----------------
        self.btn_start = ctk.CTkButton(
            self.left_panel,
            text="▶  START SECURITY AUDIT",
            fg_color=THEME["accent_blue"],
            hover_color=THEME["accent_blue_hover"],
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#FFFFFF",
            height=38,
            corner_radius=6,
            command=self.start_audit,
        )
        self.btn_start.grid(row=19, column=0, sticky="ew", padx=12, pady=(4, 6))

        action_subframe = ctk.CTkFrame(self.left_panel, fg_color="transparent")
        action_subframe.grid(row=20, column=0, sticky="ew", padx=12, pady=(0, 8))
        action_subframe.grid_columnconfigure(0, weight=1)
        action_subframe.grid_columnconfigure(1, weight=1)

        self.btn_abort = ctk.CTkButton(
            action_subframe,
            text="⏹  Abort Execution",
            fg_color=THEME["accent_red"],
            hover_color=THEME["accent_red_hover"],
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled",
            height=32,
            corner_radius=6,
            command=self.abort_audit,
        )
        self.btn_abort.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=0)

        self.btn_clear = ctk.CTkButton(
            action_subframe,
            text="↺  Reset Inputs",
            fg_color="#1E293B",
            hover_color="#334155",
            border_width=1,
            border_color=THEME["card_border"],
            font=ctk.CTkFont(size=12),
            text_color=THEME["text_primary"],
            height=32,
            corner_radius=6,
            command=self.clear_inputs,
        )
        self.btn_clear.grid(row=0, column=1, sticky="ew", padx=(4, 0), pady=0)

        # Footer Signature
        footer_label = ctk.CTkLabel(
            self.left_panel,
            text="SpoofHound Security Suite • By Ziad Abdo (@ziadabdo99)",
            font=ctk.CTkFont(size=10),
            text_color=THEME["text_dim"],
        )
        footer_label.grid(row=21, column=0, sticky="ew", padx=12, pady=(10, 8))

        # =========================================================================
        # RIGHT PANEL: Security Telemetry & Filterable Terminal Console
        # =========================================================================
        self.right_panel = ctk.CTkFrame(
            self,
            fg_color=THEME["card_bg"],
            corner_radius=10,
            border_width=1,
            border_color=THEME["card_border"],
        )
        self.right_panel.grid(row=1, column=1, sticky="nsew", padx=(6, 12), pady=(10, 12))
        self.right_panel.grid_columnconfigure(0, weight=1)
        self.right_panel.grid_rowconfigure(2, weight=1)

        # ---------------- Executive Posture & Telemetry Banner ----------------
        self.status_card = ctk.CTkFrame(
            self.right_panel,
            corner_radius=8,
            border_width=1,
            fg_color=STATUS_CONFIG[AuditStatus.IDLE]["fg_color"],
            border_color=STATUS_CONFIG[AuditStatus.IDLE]["border_color"],
        )
        self.status_card.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 8))
        self.status_card.grid_columnconfigure(0, weight=1)

        status_top_row = ctk.CTkFrame(self.status_card, fg_color="transparent")
        status_top_row.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 2))
        status_top_row.grid_columnconfigure(0, weight=1)

        self.status_badge = ctk.CTkLabel(
            status_top_row,
            text=STATUS_CONFIG[AuditStatus.IDLE]["badge"],
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=STATUS_CONFIG[AuditStatus.IDLE]["text_color"],
            anchor="w",
        )
        self.status_badge.grid(row=0, column=0, sticky="w")

        self.status_time_label = ctk.CTkLabel(
            status_top_row,
            text="Time: --",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=THEME["text_dim"],
            anchor="e",
        )
        self.status_time_label.grid(row=0, column=1, sticky="e")

        self.status_summary = ctk.CTkLabel(
            self.status_card,
            text=STATUS_CONFIG[AuditStatus.IDLE]["summary"],
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=THEME["text_bright"],
            anchor="w",
        )
        self.status_summary.grid(row=1, column=0, sticky="w", padx=12, pady=(0, 2))

        self.status_desc = ctk.CTkLabel(
            self.status_card,
            text=STATUS_CONFIG[AuditStatus.IDLE]["desc"],
            font=ctk.CTkFont(size=11),
            text_color="#CBD5E1",
            anchor="w",
            wraplength=620,
            justify="left",
        )
        self.status_desc.grid(row=2, column=0, sticky="w", padx=12, pady=(0, 4))

        self.status_remediation = ctk.CTkLabel(
            self.status_card,
            text=STATUS_CONFIG[AuditStatus.IDLE]["remediation"],
            font=ctk.CTkFont(size=11, slant="italic"),
            text_color="#94A3B8",
            anchor="w",
            wraplength=620,
            justify="left",
        )
        self.status_remediation.grid(row=3, column=0, sticky="w", padx=12, pady=(0, 10))

        # ---------------- Console Header & Filter Toolbar ----------------
        console_toolbar = ctk.CTkFrame(self.right_panel, fg_color="transparent")
        console_toolbar.grid(row=1, column=0, sticky="ew", padx=12, pady=(4, 6))
        console_toolbar.grid_columnconfigure(1, weight=1)

        console_title = ctk.CTkLabel(
            console_toolbar,
            text="LIVE SECURITY PROTOCOL CONSOLE",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["accent_cyan"],
        )
        console_title.grid(row=0, column=0, sticky="w", padx=(0, 12))

        # Filter Segmented Control
        self.filter_selector = ctk.CTkSegmentedButton(
            console_toolbar,
            values=["All Output", "Exchanges (>> / <<)", "Findings & Alerts"],
            command=self._on_filter_changed,
            selected_color="#0284C7",
            selected_hover_color="#0369A1",
            unselected_color="#1E293B",
            unselected_hover_color="#334155",
            text_color="#F8FAFC",
            font=ctk.CTkFont(size=11),
            height=26,
        )
        self.filter_selector.set("All Output")
        self.filter_selector.grid(row=0, column=1, sticky="w")

        # Console Utility Buttons (Right Side)
        console_tools = ctk.CTkFrame(console_toolbar, fg_color="transparent")
        console_tools.grid(row=0, column=2, sticky="e")

        self.autoscroll_switch = ctk.CTkSwitch(
            console_tools,
            text="Auto-scroll",
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_secondary"],
            progress_color="#0284C7",
            width=36,
            height=18,
            command=self._on_autoscroll_toggle,
        )
        self.autoscroll_switch.select()
        self.autoscroll_switch.pack(side="left", padx=(0, 8))

        self.btn_copy_log = ctk.CTkButton(
            console_tools,
            text="📋 Copy",
            width=58,
            height=26,
            fg_color="#1E293B",
            hover_color="#334155",
            font=ctk.CTkFont(size=11),
            command=self.copy_log_to_clipboard,
        )
        self.btn_copy_log.pack(side="left", padx=(0, 4))

        self.btn_clear_log = ctk.CTkButton(
            console_tools,
            text="🗑 Clear",
            width=58,
            height=26,
            fg_color="#1E293B",
            hover_color="#334155",
            font=ctk.CTkFont(size=11),
            command=self.clear_log,
        )
        self.btn_clear_log.pack(side="left", padx=(0, 4))

        self.btn_export = ctk.CTkButton(
            console_tools,
            text="💾 Export...",
            width=72,
            height=26,
            fg_color="#0284C7",
            hover_color="#0369A1",
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self.export_log,
        )
        self.btn_export.pack(side="left")

        # ---------------- Monospaced Terminal Output ----------------
        self.log_box = ctk.CTkTextbox(
            self.right_panel,
            font=ctk.CTkFont(family="Consolas", size=12),
            wrap="none",
            corner_radius=6,
            fg_color=THEME["terminal_bg"],
            border_width=1,
            border_color=THEME["card_border"],
            text_color="#E2E8F0",
        )
        self.log_box.grid(row=2, column=0, sticky="nsew", padx=12, pady=(0, 6))
        self.log_box.configure(state="disabled")

        # Configure Color Tags on internal Tkinter Text Widget
        self._configure_terminal_color_tags()

        # ---------------- Terminal Status Footer ----------------
        terminal_footer = ctk.CTkFrame(self.right_panel, fg_color="transparent")
        terminal_footer.grid(row=3, column=0, sticky="ew", padx=12, pady=(0, 10))
        terminal_footer.grid_columnconfigure(0, weight=1)

        self.session_info_label = ctk.CTkLabel(
            terminal_footer,
            text="Ready. Select preset or enter host to start.",
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        self.session_info_label.grid(row=0, column=0, sticky="w")

        self.line_count_label = ctk.CTkLabel(
            terminal_footer,
            text="Events: 0",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=THEME["text_dim"],
            anchor="e",
        )
        self.line_count_label.grid(row=0, column=1, sticky="e")

        # Initial disparity check
        self._update_disparity_inspector()

    def _configure_terminal_color_tags(self):
        """Register syntax highlighting color tags on the internal tk.Text widget."""
        tk_text = self.log_box._textbox
        tk_text.tag_configure("tag_timestamp", foreground="#64748B")
        tk_text.tag_configure("tag_send", foreground="#38BDF8")      # Cyan for client send
        tk_text.tag_configure("tag_recv", foreground="#A78BFA")      # Lavender for server reply
        tk_text.tag_configure("tag_vuln", foreground="#F87171")      # Light red for alert
        tk_text.tag_configure("tag_sec", foreground="#34D399")       # Light green for secure
        tk_text.tag_configure("tag_warn", foreground="#FBBF24")      # Amber for warning
        tk_text.tag_configure("tag_banner", foreground="#94A3B8")    # Dividers
        tk_text.tag_configure("tag_info", foreground="#CBD5E1")      # General log

    def _build_card_header(self, parent, text: str):
        """Helper to render a sleek card section divider."""
        header = ctk.CTkLabel(
            parent,
            text=text,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_secondary"],
            anchor="w",
        )
        row = parent.grid_size()[1]
        header.grid(row=row, column=0, sticky="w", padx=12, pady=(12, 2))

    def _on_target_change(self, event=None):
        """Update the header target indicator badge as user edits host/port."""
        host = self.host_entry.get().strip()
        port = self.port_entry.get().strip() or "25"
        if host:
            self.header_target_pill.configure(
                text=f"TARGET: {host}:{port}",
                text_color=THEME["accent_cyan"],
            )
        else:
            self.header_target_pill.configure(
                text="TARGET: NONE",
                text_color="#94A3B8",
            )

    def _update_disparity_inspector(self, event=None):
        """Real-time assessment of P1 (Envelope) vs P2 (MIME Header) disparity."""
        p1 = self.p1_entry.get().strip()
        p2 = self.p2_entry.get().strip()
        p2_name = self.p2_name_entry.get().strip()

        if not p1 and not p2:
            self.disparity_card.configure(
                fg_color="#0F172A",
                border_color="#1E293B",
            )
            self.disparity_badge.configure(
                text="⚡ P1/P2 DISPARITY INSPECTOR",
                text_color=THEME["accent_cyan"],
            )
            self.disparity_desc.configure(
                text="Enter P1 (MAIL FROM) and P2 (From:) addresses above to evaluate disparity posture.",
            )
            return

        effective_p2 = p2 or p1
        if p1 and effective_p2 and p1.lower() != effective_p2.lower():
            # Disparity detected!
            self.disparity_card.configure(
                fg_color="#3B1219",
                border_color="#991B1B",
            )
            self.disparity_badge.configure(
                text="⚠ DISPARITY DETECTED: SENDER HEADER MISMATCH",
                text_color="#F87171",
            )
            name_str = f'"{p2_name}" ' if p2_name else ""
            self.disparity_desc.configure(
                text=(
                    f"MTA Relay sees: <{p1}>\n"
                    f"Client MUA displays: {name_str}<{effective_p2}>\n"
                    "Posture: Tests whether Exchange/MTA permits header disparity and VIP impersonation."
                ),
            )
        else:
            # Synchronized identity
            self.disparity_card.configure(
                fg_color="#062817",
                border_color="#065F46",
            )
            self.disparity_badge.configure(
                text="✔ SENDER IDENTITY SYNCHRONIZED",
                text_color="#34D399",
            )
            name_str = f'"{p2_name}" ' if p2_name else ""
            self.disparity_desc.configure(
                text=(
                    f"MTA & Client display match: {name_str}<{p1}>\n"
                    "Posture: Standard anonymous relay test without header disparity."
                ),
            )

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

        self._update_disparity_inspector()
        self._append_log_event("ALL", f"[*] Applied preset profile: '{choice}'\n", "tag_info")

    def clear_inputs(self):
        """Reset input fields to clean default state."""
        self.preset_menu.set("Custom / Manual Configuration")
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
        self._on_target_change()
        self._update_disparity_inspector()
        self.session_info_label.configure(text="Inputs cleared. Ready.")

    def update_status(self, status: AuditStatus):
        """Update the status badge card styling, description, and remediation note."""
        config = STATUS_CONFIG.get(status, STATUS_CONFIG[AuditStatus.IDLE])
        self.status_card.configure(
            fg_color=config["fg_color"],
            border_color=config["border_color"],
        )
        self.status_badge.configure(
            text=config["badge"],
            text_color=config["text_color"],
        )
        self.status_summary.configure(text=config["summary"])
        self.status_desc.configure(text=config["desc"])
        self.status_remediation.configure(text=config["remediation"])

        # Update Top Header chip as well
        if status == AuditStatus.IDLE:
            self.header_status_chip.configure(text="● IDLE", fg_color="#0F172A", text_color="#94A3B8")
        elif status == AuditStatus.RUNNING:
            self.header_status_chip.configure(text="⚡ AUDITING...", fg_color="#0C2340", text_color="#38BDF8")
        elif status == AuditStatus.VULNERABLE:
            self.header_status_chip.configure(text="🚨 VULNERABLE", fg_color="#380D12", text_color="#F87171")
        elif status in (AuditStatus.SECURE_AUTH_REQUIRED, AuditStatus.SECURE_RELAY_DENIED):
            self.header_status_chip.configure(text="🛡️ PROTECTED", fg_color="#062817", text_color="#34D399")
        elif status == AuditStatus.ERROR:
            self.header_status_chip.configure(text="⚠ ERROR", fg_color="#2A1804", text_color="#FBBF24")

    def _on_filter_changed(self, choice: str):
        """Switch active terminal filter category and re-render log buffer."""
        if choice == "Exchanges (>> / <<)":
            self.current_filter_category = "SMTP"
        elif choice == "Findings & Alerts":
            self.current_filter_category = "FINDINGS"
        else:
            self.current_filter_category = "ALL"

        self._render_filtered_log()

    def _on_autoscroll_toggle(self):
        """Toggle auto-scroll behavior."""
        self.auto_scroll = bool(self.autoscroll_switch.get())

    def _append_log_event(self, category: str, line: str, tag: str):
        """Append an event to in-memory history and write to terminal if matching filter."""
        self.raw_log_history.append((category, line, tag))
        self.line_count_label.configure(text=f"Events: {len(self.raw_log_history)}")

        # Check filter condition
        should_render = (
            self.current_filter_category == "ALL"
            or (self.current_filter_category == "SMTP" and category == "SMTP")
            or (self.current_filter_category == "FINDINGS" and category == "FINDINGS")
        )

        if should_render:
            self._write_to_textbox(line, tag)

    def _write_to_textbox(self, line: str, tag: str):
        """Write text line with tag to internal tk.Text widget."""
        tk_text = self.log_box._textbox
        tk_text.configure(state="normal")
        tk_text.insert("end", line, (tag,))
        if self.auto_scroll:
            tk_text.see("end")
        tk_text.configure(state="disabled")

    def _render_filtered_log(self):
        """Re-render the terminal text box according to the active filter category."""
        tk_text = self.log_box._textbox
        tk_text.configure(state="normal")
        tk_text.delete("1.0", "end")

        for category, line, tag in self.raw_log_history:
            if (
                self.current_filter_category == "ALL"
                or (self.current_filter_category == "SMTP" and category == "SMTP")
                or (self.current_filter_category == "FINDINGS" and category == "FINDINGS")
            ):
                tk_text.insert("end", line, (tag,))

        if self.auto_scroll:
            tk_text.see("end")
        tk_text.configure(state="disabled")

    def clear_log(self):
        """Clear all contents from both history and terminal display."""
        self.raw_log_history.clear()
        tk_text = self.log_box._textbox
        tk_text.configure(state="normal")
        tk_text.delete("1.0", "end")
        tk_text.configure(state="disabled")
        self.line_count_label.configure(text="Events: 0")

    def copy_log_to_clipboard(self):
        """Copy current terminal buffer directly to operating system clipboard."""
        content = self.log_box.get("1.0", "end").strip()
        if not content:
            self.session_info_label.configure(text="Terminal is empty. Nothing to copy.")
            return

        self.clipboard_clear()
        self.clipboard_append(content)
        self.session_info_label.configure(text="✔ Log copied to clipboard.")
        self.after(2500, lambda: self.session_info_label.configure(text="Ready."))

    def export_log(self):
        """Prompt user for destination and export structured audit report to file."""
        content = self.log_box.get("1.0", "end").strip()
        if not content:
            messagebox.showinfo("Export Log", "Log is currently empty. Nothing to export.")
            return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_filename = f"spoofhound_audit_{timestamp}.log"

        file_path = filedialog.asksaveasfilename(
            parent=self,
            title="Save Security Audit Report",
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
                host = self.host_entry.get().strip() or "N/A"
                port = self.port_entry.get().strip() or "25"
                p1 = self.p1_entry.get().strip() or "N/A"
                p2 = self.p2_entry.get().strip() or "N/A"
                rcpt = self.rcpt_entry.get().strip() or "N/A"

                report_header = (
                    "================================================================================\n"
                    "SPOOFHOUND SECURITY AUDIT REPORT\n"
                    f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"Target Connector: {host}:{port}\n"
                    f"P1 Envelope Sender: {p1}\n"
                    f"P2 Header Sender:   {p2}\n"
                    f"Recipient Target:   {rcpt}\n"
                    "================================================================================\n\n"
                )

                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(report_header + content + "\n")
                messagebox.showinfo("Export Successful", f"Audit report successfully exported to:\n{file_path}")
            except Exception as e:
                messagebox.showerror("Export Failed", f"Could not save audit report file:\n{e}")

    def _show_guide_modal(self):
        """Display an interactive Quick Guide / Security Knowledge popup."""
        guide = ctk.CTkToplevel(self)
        guide.title("SpoofHound Security Guide & Methodology")
        guide.geometry("640x550")
        guide.minsize(540, 440)
        guide.configure(fg_color=THEME["bg_canvas"])
        guide.grab_set()

        if os.path.exists(ICON_ICO_PATH):
            try:
                guide.iconbitmap(ICON_ICO_PATH)
            except Exception:
                pass
        if self.app_icon_photo:
            try:
                guide.iconphoto(False, self.app_icon_photo)
            except Exception:
                pass

        guide_frame = ctk.CTkScrollableFrame(
            guide,
            fg_color=THEME["card_bg"],
            corner_radius=8,
            border_width=1,
            border_color=THEME["card_border"],
            label_text="  SPOOFHOUND SECURITY AUDIT GUIDE",
            label_font=ctk.CTkFont(size=13, weight="bold"),
            label_text_color=THEME["accent_cyan"],
        )
        guide_frame.pack(fill="both", expand=True, padx=14, pady=14)

        if self.logo_guide_img:
            modal_brand_box = ctk.CTkFrame(guide_frame, fg_color="transparent")
            modal_brand_box.pack(fill="x", padx=12, pady=(8, 12))

            modal_logo = ctk.CTkLabel(modal_brand_box, image=self.logo_guide_img, text="")
            modal_logo.pack(side="left", padx=(0, 14))

            modal_title_box = ctk.CTkFrame(modal_brand_box, fg_color="transparent")
            modal_title_box.pack(side="left", fill="both", expand=True)

            modal_title = ctk.CTkLabel(
                modal_title_box,
                text="SpoofHound Security Suite",
                font=ctk.CTkFont(family="Segoe UI", size=16, weight="bold"),
                text_color=THEME["accent_cyan"],
                anchor="w",
            )
            modal_title.pack(anchor="w")

            modal_subtitle = ctk.CTkLabel(
                modal_title_box,
                text="Internal SMTP Relay & P1/P2 Disparity Diagnostic Framework",
                font=ctk.CTkFont(size=11),
                text_color=THEME["text_secondary"],
                anchor="w",
            )
            modal_subtitle.pack(anchor="w")

        guide_text = (
            "ABOUT SPOOFHOUND:\n"
            "SpoofHound is an internal security assessment utility designed to evaluate "
            "SMTP Receive Connectors, Anonymous Relay permissions, and P1/P2 Header Disparity "
            "vulnerabilities in corporate Microsoft Exchange, Office 365 hybrid, and Postfix environments.\n\n"
            "KEY SECURITY CONCEPTS:\n\n"
            "1. P1 Envelope Sender (MAIL FROM):\n"
            "   The SMTP protocol-level sender address passed to the MTA. Mail transfer agents use "
            "   this for routing, bounce delivery (NDR/Return-Path), and SPF verification.\n\n"
            "2. P2 Header Sender (From:):\n"
            "   The MIME message header address rendered visually inside email clients (e.g. Outlook, Apple Mail). "
            "   Recipients use this to identify who the email appears to be from.\n\n"
            "3. P1 vs P2 Disparity Risk:\n"
            "   If an internal receive connector permits anonymous submission and does not enforce sender authentication "
            "   or header alignment (DMARC/SPF), an attacker can specify an arbitrary VIP (e.g. CEO) in P2 while using a "
            "   benign or scanner address in P1, leading to spoofed internal emails appearing without warning badges.\n\n"
            "EXPECTED POSTURE OUTCOMES:\n"
            "• PROTECTED (530): Connector rejects anonymous submissions; requires TLS and authentication.\n"
            "• PROTECTED (550): Connector denies relay access to the specified recipient domain.\n"
            "• VULNERABLE (250): Connector accepts anonymous internal relaying without authentication.\n\n"
            "AUTHORIZED TESTING NOTICE:\n"
            "Only run this tool against mail servers, relay connectors, and domains you have explicit authorization to audit."
        )

        content_label = ctk.CTkLabel(
            guide_frame,
            text=guide_text,
            font=ctk.CTkFont(size=11),
            text_color="#E2E8F0",
            justify="left",
            wraplength=560,
        )
        content_label.pack(padx=12, pady=12, anchor="w")

        btn_close = ctk.CTkButton(
            guide,
            text="Close Guide",
            width=100,
            height=30,
            fg_color="#1E293B",
            hover_color="#334155",
            command=guide.destroy,
        )
        btn_close.pack(pady=(0, 14))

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
        self.audit_start_time = time.time()
        self.btn_start.configure(state="disabled")
        self.btn_clear.configure(state="disabled")
        self.preset_menu.configure(state="disabled")
        self.btn_abort.configure(state="normal")
        self.update_status(AuditStatus.RUNNING)
        self.session_info_label.configure(text=f"Auditing target connector {host}:{port}...")
        self.status_time_label.configure(text="Running...")

        self.abort_event = threading.Event()

        banner_line = "=" * 68 + "\n"
        init_line = f"[{datetime.now().strftime('%H:%M:%S')}] INITIATING SMTP RELAY AUDIT -> {host}:{port}\n"
        self._append_log_event("ALL", f"\n{banner_line}", "tag_banner")
        self._append_log_event("ALL", init_line, "tag_info")
        self._append_log_event("ALL", banner_line, "tag_banner")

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
            abort_msg = f"[{datetime.now().strftime('%H:%M:%S')}] [!] Abort requested by user. Terminating socket...\n"
            self._append_log_event("FINDINGS", abort_msg, "tag_warn")
            self.btn_abort.configure(state="disabled")
            self.session_info_label.configure(text="Aborting active audit...")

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

                    category = "ALL"
                    tag = "tag_info"

                    if level == "SEND":
                        category = "SMTP"
                        tag = "tag_send"
                        formatted = f"[{timestamp}] >> {message}\n"
                    elif level == "RECV":
                        category = "SMTP"
                        tag = "tag_recv"
                        formatted = f"[{timestamp}] << {message}\n"
                    elif level == "ALERT":
                        category = "FINDINGS"
                        tag = "tag_vuln"
                        formatted = f"[{timestamp}] [!] {message}\n"
                    elif level == "WARN":
                        category = "FINDINGS"
                        tag = "tag_warn"
                        formatted = f"[{timestamp}] [?] {message}\n"
                    elif level == "ERROR":
                        category = "FINDINGS"
                        tag = "tag_vuln"
                        formatted = f"[{timestamp}] [-] {message}\n"
                    elif message.startswith("="):
                        tag = "tag_banner"
                        formatted = f"{message}\n"
                    else:
                        tag = "tag_info"
                        formatted = f"[{timestamp}] [*] {message}\n"

                    self._append_log_event(category, formatted, tag)

                    if status and status != AuditStatus.RUNNING:
                        self.update_status(status)

                elif msg_type == "FINISHED":
                    _, final_status = item
                    self.is_running = False
                    elapsed = time.time() - self.audit_start_time
                    self.update_status(final_status)
                    self.status_time_label.configure(text=f"Duration: {elapsed:.2f}s")
                    self.btn_start.configure(state="normal")
                    self.btn_clear.configure(state="normal")
                    self.preset_menu.configure(state="normal")
                    self.btn_abort.configure(state="disabled")
                    self.session_info_label.configure(
                        text=f"Audit completed in {elapsed:.2f}s: {final_status.value}."
                    )
                    end_msg = f"[{datetime.now().strftime('%H:%M:%S')}] AUDIT SEQUENCE COMPLETED -> {final_status.value} (took {elapsed:.2f}s)\n\n"
                    self._append_log_event("ALL", end_msg, "tag_sec" if "SECURE" in final_status.name else "tag_info")

        except queue.Empty:
            pass
        finally:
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
