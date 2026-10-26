#!/usr/bin/env python3
"""
smtp-spoof.py - Internal SMTP Relay & P1/P2 Header Testing CLI.

Designed for security audits in Microsoft Exchange and corporate SMTP environments.
Tests whether internal receive connectors allow anonymous relaying and evaluates
P1 (Envelope / MAIL FROM) vs. P2 (MIME / From:) sender discrepancies.
Delegates core audit and socket handling to smtp_core.py.
"""

import sys
import argparse
from typing import Optional

from smtp_core import SMTPTester, AuditStatus


def cli_logger(level: str, message: str, status: Optional[AuditStatus] = None) -> None:
    """Format core engine events into CLI output."""
    if level == "SEND":
        print(f">> {message}")
    elif level == "RECV":
        print(f"<< {message}")
    elif level == "ALERT":
        if status == AuditStatus.VULNERABLE or "VULNERABILITY DETECTED" in message:
            print("\n" + "!" * 60)
            print(f"[!] {message}")
            print("!" * 60)
        elif status in (AuditStatus.SECURE_AUTH_REQUIRED, AuditStatus.SECURE_RELAY_DENIED):
            print(f"\n[+] {message}")
        else:
            print(f"[!] {message}")
    elif level == "WARN":
        print(f"[!] {message}")
    elif level == "ERROR":
        print(f"[-] {message}")
    elif level == "INFO":
        if message.startswith("="):
            print(message)
        elif any(message.startswith(prefix) for prefix in ("Target Relay:", "P1 Envelope", "P2 Display", "Recipient:")):
            print(message)
        else:
            print(f"[*] {message}")
    else:
        print(f"[{level}] {message}")


def read_multiline_input(prompt_text: str) -> str:
    """Read multiline text from stdin until EOF (^Z on Windows, ^D on Unix)."""
    eof_key = "^Z (then Enter)" if sys.platform.startswith("win") else "^D"
    print(f"\n{prompt_text}")
    print(f"--- Enter message body below. Press {eof_key} on a new line to finish ---")
    lines = sys.stdin.read()
    return lines


def parse_args():
    parser = argparse.ArgumentParser(
        description="SpoofHound: Internal SMTP Relay & P1/P2 Header Spoofing Audit Tool",
        epilog="Developed by Ziad Abdo (@ziadabdo99) | https://github.com/ziadabdo99/SpoofHound",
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
        print("  🐾 SpoofHound: Internal SMTP Relay & P1/P2 Audit Tool")
        print("  Developed by: Ziad Abdo (@ziadabdo99)")
        print("  (Interactive Mode - Press Ctrl+C to abort)")
        print("=" * 60 + "\n")

        try:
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
        except KeyboardInterrupt:
            print("\n[-] Operation aborted by user.")
            sys.exit(0)
    else:
        host = args.host
        port = args.port
        p1_sender = args.p1
        p2_sender = args.p2
        p2_name = args.p2_name
        recipient = args.rcpt
        subject = args.subject
        body = args.body or "This is an internal SMTP security assessment test message."

    tester = SMTPTester(host=host, port=port, timeout=args.timeout, log_callback=cli_logger)
    try:
        status = tester.run_audit(
            p1_sender=p1_sender,
            p2_sender=p2_sender,
            p2_name=p2_name,
            recipient=recipient,
            subject=subject,
            body=body,
        )
        return status
    except KeyboardInterrupt:
        print("\n[-] Audit aborted by user.")
        sys.exit(0)
    except Exception as e:
        print(f"[-] Unexpected error during audit: {e}")
        sys.exit(1)
    finally:
        tester.close()


if __name__ == "__main__":
    main()
