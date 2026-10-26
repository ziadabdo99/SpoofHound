#!/usr/bin/env python3
"""
smtp-spoof.py - Internal SMTP Relay & P1/P2 Header Testing Tool.

Designed for security audits in Microsoft Exchange and corporate SMTP environments.
Tests whether internal receive connectors allow anonymous relaying and evaluate
P1 (Envelope / MAIL FROM) vs. P2 (MIME / From:) sender discrepancies.
"""

import sys
import socket
import time
import argparse
from datetime import datetime, timezone

def read_multiline_input(prompt_text):
    """Read multiline text from stdin until EOF (^Z on Windows, ^D on Unix)."""
    eof_key = "^Z (then Enter)" if sys.platform.startswith("win") else "^D"
    print(f"\n{prompt_text}")
    print(f"--- Enter message body below. Press {eof_key} on a new line to finish ---")
    lines = sys.stdin.read()
    return lines

class SMTPTester:
    def __init__(self, host, port=25, timeout=15):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None

    def connect(self):
        print(f"[*] Connecting to {self.host}:{self.port} (timeout: {self.timeout}s)...")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.host, self.port))
        banner = self._recv_response()
        print(f"<< [Banner] {banner.strip()}")
        return banner

    def _recv_response(self):
        """Read until the complete SMTP response is received."""
        response = b""
        while True:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            response += chunk
            # An SMTP response line ends with CRLF.
            # Multi-line responses have '-' as 4th char (e.g. '250-'); final line has ' ' (e.g. '250 ').
            decoded = response.decode("utf-8", errors="replace")
            lines = decoded.splitlines()
            if lines:
                last_line = lines[-1]
                if len(last_line) >= 4 and last_line[3] == " ":
                    break
                elif len(last_line) < 4 and len(response) > 0:
                    # In case of short single-line response
                    break
        return response.decode("utf-8", errors="replace")

    def send_cmd(self, cmd):
        """Send an SMTP command and return decoded server response."""
        print(f">> {cmd.strip()}")
        self.sock.sendall(cmd.encode("utf-8"))
        res = self._recv_response()
        print(f"<< {res.strip()}")
        return res

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            print("[*] Connection closed.")

    def run_audit(self, p1_sender, p2_sender, p2_name, recipient, subject, body, helo_host="internal-test.local"):
        print("\n" + "=" * 60)
        print(" STARTING INTERNAL SMTP AUDIT")
        print("=" * 60)
        print(f"Target Relay:            {self.host}:{self.port}")
        print(f"P1 Envelope Sender:      {p1_sender}  (used in MAIL FROM)")
        print(f"P2 Display Header:       {p2_sender}  (rendered in From: header)")
        if p2_name:
            print(f"P2 Display Name:         {p2_name}")
        print(f"Recipient:               {recipient}  (used in RCPT TO & To:)")
        print("=" * 60 + "\n")

        # 1. EHLO / HELO
        ehlo_res = self.send_cmd(f"EHLO {helo_host}\r\n")
        if not ehlo_res.startswith("250"):
            print("[!] EHLO rejected or unsupported, falling back to HELO...")
            helo_res = self.send_cmd(f"HELO {helo_host}\r\n")
            if not helo_res.startswith("250"):
                print("[-] Server rejected HELO. Exiting.")
                return False

        # 2. MAIL FROM (P1 Envelope Sender)
        mail_res = self.send_cmd(f"MAIL FROM:<{p1_sender}>\r\n")
        if mail_res.startswith("530"):
            print("\n[+] AUDIT RESULT: Server enforces authentication (530 Must issue a STARTTLS / Auth required).")
            print("    The connector does NOT allow anonymous relaying for this sender.")
            return False
        elif not mail_res.startswith("250"):
            print(f"\n[-] MAIL FROM rejected with code {mail_res[:3]}.")
            return False

        # 3. RCPT TO (Recipient)
        rcpt_res = self.send_cmd(f"RCPT TO:<{recipient}>\r\n")
        if rcpt_res.startswith("550") or rcpt_res.startswith("554"):
            print("\n[+] AUDIT RESULT: Server rejected recipient (Relay Access Denied).")
            print("    The connector does not relay to this target recipient.")
            return False
        elif not rcpt_res.startswith("250") and not rcpt_res.startswith("251"):
            print(f"\n[-] RCPT TO rejected with code {rcpt_res[:3]}.")
            return False

        # 4. DATA (P2 Header + Payload)
        data_res = self.send_cmd("DATA\r\n")
        if not data_res.startswith("354"):
            print(f"[-] Server refused DATA command: {data_res.strip()}")
            return False

        date_header = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
        from_header_val = f'"{p2_name}" <{p2_sender}>' if p2_name else f"<{p2_sender}>"

        # Build RFC 5322 payload with P2 header
        payload = (
            f"From: {from_header_val}\r\n"
            f"To: <{recipient}>\r\n"
            f"Date: {date_header}\r\n"
            f"Subject: {subject}\r\n"
            f"X-Mailer: Internal-SMTP-Audit-Tool\r\n"
            f"\r\n"
            f"{body}\r\n"
            f".\r\n"
        )

        send_res = self.send_cmd(payload)

        # 5. Evaluate final status
        if send_res.startswith("250"):
            print("\n" + "!" * 60)
            print("[!] VULNERABILITY DETECTED: Anonymous Internal Relay Accepted")
            print("    The server queued the message without requiring authentication.")
            if p1_sender.lower() != p2_sender.lower():
                print(f"    P1 ({p1_sender}) and P2 ({p2_sender}) disparity was accepted.")
                print("    In Outlook/Exchange, this may display as internal sender without warnings")
                print("    if Receive Connector authentication and DMARC/SPF checks are not enforced.")
            print("!" * 60)
        else:
            print(f"\n[*] Server response to DATA payload: {send_res.strip()}")

        self.send_cmd("QUIT\r\n")
        return True


def parse_args():
    parser = argparse.ArgumentParser(
        description="Internal SMTP Relay & P1/P2 Header Spoofing Audit Tool"
    )
    parser.add_argument("--host", help="Internal SMTP Relay / Exchange Server IP or hostname")
    parser.add_argument("--port", type=int, default=25, help="SMTP port (default: 25)")
    parser.add_argument("--timeout", type=int, default=15, help="Socket connection timeout in seconds (default: 15)")
    parser.add_argument("--p1", help="P1 Envelope Sender (used in 'MAIL FROM')")
    parser.add_argument("--p2", help="P2 Header Sender (used in 'From:' display header)")
    parser.add_argument("--p2-name", default="", help="P2 Display Name (e.g., 'CEO Name')")
    parser.add_argument("--rcpt", help="Recipient address (used in 'RCPT TO')")
    parser.add_argument("--subject", default="Internal Configuration Audit Test", help="Email subject line")
    parser.add_argument("--body", help="Message body text (if omitted, prompts for input)")
    return parser.parse_args()


def main():
    args = parse_args()

    # If essential arguments are missing, fall back to interactive mode
    if not (args.host and args.p1 and args.p2 and args.rcpt):
        print("=" * 60)
        print("  Internal SMTP Relay & P1/P2 Header Audit Tool")
        print("  (Interactive Mode - Press Ctrl+C to abort)")
        print("=" * 60 + "\n")

        host = args.host or input("Target Relay Host/IP (e.g. 192.168.1.10): ").strip()
        port_input = input(f"Port [{args.port}]: ").strip()
        port = int(port_input) if port_input else args.port

        print("\n--- Sender Configuration (P1 vs P2) ---")
        p1_sender = args.p1 or input("P1 Envelope Sender (MAIL FROM, e.g. printer@corp.local): ").strip()
        p2_sender = args.p2 or input("P2 Header Sender (From:, e.g. exec@company.com): ").strip()
        p2_name = args.p2_name or input("P2 Display Name [Optional, e.g. Chief Executive]: ").strip()

        print("\n--- Recipient & Content ---")
        recipient = args.rcpt or input("Recipient Address (RCPT TO): ").strip()
        subject = input(f"Subject [{args.subject}]: ").strip() or args.subject

        if args.body:
            body = args.body
        else:
            body = read_multiline_input("Message Body:")
    else:
        host = args.host
        port = args.port
        p1_sender = args.p1
        p2_sender = args.p2
        p2_name = args.p2_name
        recipient = args.rcpt
        subject = args.subject
        body = args.body or "This is an internal SMTP security assessment test message."

    tester = SMTPTester(host=host, port=port, timeout=args.timeout)
    try:
        tester.connect()
        tester.run_audit(
            p1_sender=p1_sender,
            p2_sender=p2_sender,
            p2_name=p2_name,
            recipient=recipient,
            subject=subject,
            body=body
        )
    except ConnectionRefusedError:
        print(f"[-] Connection refused by {host}:{port}. Verify the service is running and accessible.")
    except socket.timeout:
        print(f"[-] Connection to {host}:{port} timed out after {args.timeout}s.")
    except Exception as e:
        print(f"[-] Unexpected error during audit: {e}")
    finally:
        tester.close()


if __name__ == "__main__":
    main()
