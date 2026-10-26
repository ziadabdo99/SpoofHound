"""
smtp_core.py - Core SMTP Relay and P1/P2 Header Testing Engine for SpoofHound.

Provides decoupled audit logic, status enumerations, and real-time
callback-driven logging for both CLI and GUI interfaces.
"""

__author__ = "Ziad Abdo (@ziadabdo99)"
__project__ = "SpoofHound"

import socket
import threading
from enum import Enum
from datetime import datetime, timezone
from typing import Optional, Callable


class AuditStatus(Enum):
    """Represents the posture/result of an SMTP security audit."""
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    VULNERABLE = "VULNERABLE"
    SECURE_AUTH_REQUIRED = "SECURE_AUTH_REQUIRED"
    SECURE_RELAY_DENIED = "SECURE_RELAY_DENIED"
    ERROR = "ERROR"


class SMTPTester:
    """Core SMTP audit tester supporting streaming log callbacks and cancellation."""

    def __init__(
        self,
        host: str,
        port: int = 25,
        timeout: int = 15,
        log_callback: Optional[Callable[[str, str, Optional[AuditStatus]], None]] = None,
        abort_event: Optional[threading.Event] = None,
    ):
        self.host = host
        self.port = int(port)
        self.timeout = int(timeout)
        self.log_callback = log_callback or self._default_log
        self.abort_event = abort_event
        self.sock: Optional[socket.socket] = None

    @staticmethod
    def _default_log(level: str, message: str, status: Optional[AuditStatus] = None) -> None:
        """Default fallback console logger when no callback is provided."""
        if status:
            print(f"[{level}] [{status.value}] {message}")
        else:
            print(f"[{level}] {message}")

    def _log(self, level: str, message: str, status: Optional[AuditStatus] = None) -> None:
        """Internal helper to safely invoke the log callback."""
        if self.log_callback:
            try:
                self.log_callback(level, message, status)
            except Exception:
                pass

    def _check_aborted(self) -> None:
        """Check if an abort has been requested and raise InterruptedError if so."""
        if self.abort_event and self.abort_event.is_set():
            raise InterruptedError("Audit operation aborted by user.")

    def connect(self) -> str:
        """Connect to the target SMTP host:port and return the greeting banner."""
        self._check_aborted()
        self._log("INFO", f"Connecting to {self.host}:{self.port} (timeout: {self.timeout}s)...")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.host, self.port))
        banner = self._recv_response()
        self._log("RECV", f"[Banner] {banner.strip()}")
        return banner

    def _recv_response(self) -> str:
        """Read until a complete SMTP response is received from the socket."""
        response = b""
        while True:
            self._check_aborted()
            if self.sock is None:
                break
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            response += chunk
            decoded = response.decode("utf-8", errors="replace")
            if decoded.endswith("\n"):
                lines = decoded.splitlines()
                if lines:
                    last_line = lines[-1]
                    # RFC 5321: multi-line has '-' at 4th char ('250-'); last line has ' ' ('250 ')
                    if len(last_line) >= 4 and last_line[3] == " ":
                        break
                    elif len(last_line) < 4 and len(response) > 0:
                        break
        return response.decode("utf-8", errors="replace")

    def send_cmd(self, cmd: str) -> str:
        """Send an SMTP command and return decoded server response."""
        self._check_aborted()
        if self.sock is None:
            raise ConnectionError("Socket is not connected.")
        self._log("SEND", cmd.strip())
        self.sock.sendall(cmd.encode("utf-8"))
        res = self._recv_response()
        self._log("RECV", res.strip())
        return res

    def close(self) -> None:
        """Close the socket connection cleanly."""
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            finally:
                self.sock = None
            self._log("INFO", "Connection closed.")

    def run_audit(
        self,
        p1_sender: str,
        p2_sender: str,
        p2_name: str,
        recipient: str,
        subject: str,
        body: str,
        helo_host: str = "internal-test.local",
    ) -> AuditStatus:
        """
        Execute full SMTP relay and P1/P2 audit sequence.

        Returns:
            AuditStatus representing the outcome of the audit.
        """
        self._log("INFO", "=" * 60, AuditStatus.RUNNING)
        self._log("INFO", f"Target Relay:            {self.host}:{self.port}")
        self._log("INFO", f"P1 Envelope Sender:      {p1_sender}  (used in MAIL FROM)")
        self._log("INFO", f"P2 Display Header:       {p2_sender}  (rendered in From: header)")
        if p2_name:
            self._log("INFO", f"P2 Display Name:         {p2_name}")
        self._log("INFO", f"Recipient:               {recipient}  (used in RCPT TO & To:)")
        self._log("INFO", "=" * 60)

        try:
            if self.sock is None:
                self.connect()

            # 1. EHLO / HELO fallback
            ehlo_res = self.send_cmd(f"EHLO {helo_host}\r\n")
            if not ehlo_res.startswith("250"):
                self._log("WARN", "EHLO rejected or unsupported, falling back to HELO...")
                helo_res = self.send_cmd(f"HELO {helo_host}\r\n")
                if not helo_res.startswith("250"):
                    self._log("ERROR", "Server rejected HELO. Exiting.", AuditStatus.ERROR)
                    return AuditStatus.ERROR

            # 2. MAIL FROM (P1 Envelope Sender)
            mail_res = self.send_cmd(f"MAIL FROM:<{p1_sender}>\r\n")
            if mail_res.startswith("530"):
                self._log(
                    "ALERT",
                    "AUDIT RESULT: Server enforces authentication (530 Must issue a STARTTLS / Auth required).",
                    AuditStatus.SECURE_AUTH_REQUIRED,
                )
                self._log("INFO", "The connector does NOT allow anonymous relaying for this sender.")
                return AuditStatus.SECURE_AUTH_REQUIRED
            elif not mail_res.startswith("250"):
                self._log("ERROR", f"MAIL FROM rejected with code {mail_res[:3]}.", AuditStatus.ERROR)
                return AuditStatus.ERROR

            # 3. RCPT TO (Recipient)
            rcpt_res = self.send_cmd(f"RCPT TO:<{recipient}>\r\n")
            if rcpt_res.startswith("550") or rcpt_res.startswith("554"):
                self._log(
                    "ALERT",
                    f"AUDIT RESULT: Server rejected recipient (Relay Access Denied: {rcpt_res.strip()}).",
                    AuditStatus.SECURE_RELAY_DENIED,
                )
                self._log("INFO", "The connector does not relay to this target recipient.")
                return AuditStatus.SECURE_RELAY_DENIED
            elif not rcpt_res.startswith("250") and not rcpt_res.startswith("251"):
                self._log("ERROR", f"RCPT TO rejected with code {rcpt_res[:3]}.", AuditStatus.ERROR)
                return AuditStatus.ERROR

            # 4. DATA (P2 Header + Payload)
            data_res = self.send_cmd("DATA\r\n")
            if not data_res.startswith("354"):
                self._log("ERROR", f"Server refused DATA command: {data_res.strip()}", AuditStatus.ERROR)
                return AuditStatus.ERROR

            date_header = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
            from_header_val = f'"{p2_name}" <{p2_sender}>' if p2_name else f"<{p2_sender}>"

            # RFC 5321 dot-stuffing: leading period escaped with additional period
            safe_body = "\r\n".join(".." + line if line.startswith(".") else line for line in body.splitlines())

            payload = (
                f"From: {from_header_val}\r\n"
                f"To: <{recipient}>\r\n"
                f"Date: {date_header}\r\n"
                f"Subject: {subject}\r\n"
                f"X-Mailer: SpoofHound-Audit-Tool (by Ziad Abdo)\r\n"
                f"\r\n"
                f"{safe_body}\r\n"
                f".\r\n"
            )

            send_res = self.send_cmd(payload)

            # 5. Evaluate final status
            if send_res.startswith("250"):
                self._log(
                    "ALERT",
                    "VULNERABILITY DETECTED: Anonymous Internal Relay Accepted!",
                    AuditStatus.VULNERABLE,
                )
                self._log("ALERT", "The server queued the message without requiring authentication.")
                if p1_sender.lower() != p2_sender.lower():
                    self._log("WARN", f"P1 ({p1_sender}) and P2 ({p2_sender}) disparity was accepted.")
                    self._log(
                        "WARN",
                        "In Outlook/Exchange, this may display as internal sender without warnings "
                        "if Receive Connector authentication and DMARC/SPF checks are not enforced.",
                    )
                return AuditStatus.VULNERABLE
            else:
                self._log("ERROR", f"Server response to DATA payload: {send_res.strip()}", AuditStatus.ERROR)
                return AuditStatus.ERROR

        except InterruptedError as e:
            self._log("WARN", f"Audit aborted: {e}", AuditStatus.IDLE)
            return AuditStatus.IDLE
        except (ConnectionRefusedError, socket.timeout, socket.error, Exception) as e:
            self._log("ERROR", f"Audit failed: {e}", AuditStatus.ERROR)
            return AuditStatus.ERROR
        finally:
            if self.sock:
                try:
                    if not (self.abort_event and self.abort_event.is_set()):
                        self.send_cmd("QUIT\r\n")
                    else:
                        self.sock.sendall(b"QUIT\r\n")
                except Exception:
                    pass
            self.close()
