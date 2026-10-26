"""Unit tests for smtp_core.py"""
import unittest
import threading
from unittest.mock import MagicMock, patch

from smtp_core import AuditStatus, SMTPTester


class TestAuditStatusEnum(unittest.TestCase):
    def test_enum_members(self):
        expected = {
            "IDLE": "IDLE",
            "RUNNING": "RUNNING",
            "VULNERABLE": "VULNERABLE",
            "SECURE_AUTH_REQUIRED": "SECURE_AUTH_REQUIRED",
            "SECURE_RELAY_DENIED": "SECURE_RELAY_DENIED",
            "ERROR": "ERROR",
        }
        for name, value in expected.items():
            self.assertTrue(hasattr(AuditStatus, name), f"Missing enum member {name}")
            self.assertEqual(getattr(AuditStatus, name).value, value)


class TestSMTPTester(unittest.TestCase):
    def test_init_defaults(self):
        tester = SMTPTester("mail.example.com")
        self.assertEqual(tester.host, "mail.example.com")
        self.assertEqual(tester.port, 25)
        self.assertEqual(tester.timeout, 15)
        self.assertIsNone(tester.abort_event)
        self.assertIsNotNone(tester.log_callback)

    def test_custom_callback(self):
        logs = []
        def my_cb(level, message, status=None):
            logs.append((level, message, status))

        tester = SMTPTester("mail.example.com", port=587, timeout=10, log_callback=my_cb)
        tester._log("INFO", "Test message", AuditStatus.RUNNING)

        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0], ("INFO", "Test message", AuditStatus.RUNNING))

    def test_abort_event(self):
        abort_ev = threading.Event()
        abort_ev.set()

        logs = []
        def my_cb(level, message, status=None):
            logs.append((level, message, status))

        tester = SMTPTester("127.0.0.1", port=25, log_callback=my_cb, abort_event=abort_ev)
        verdict = tester.run_audit("p1@test.local", "p2@test.local", "P2", "rcpt@test.local", "Sub", "Body")
        self.assertEqual(verdict, AuditStatus.IDLE)
        self.assertTrue(any("abort" in msg[1].lower() for msg in logs))

    @patch("socket.socket")
    def test_run_audit_vulnerable(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_socket_cls.return_value = mock_sock

        # Responses for: banner, EHLO, MAIL FROM, RCPT TO, DATA, Payload, QUIT
        responses = [
            b"220 mail.corp.local ESMTP\r\n",
            b"250-mail.corp.local\r\n250 SIZE 10240000\r\n",
            b"250 2.1.0 Sender OK\r\n",
            b"250 2.1.5 Recipient OK\r\n",
            b"354 Start mail input; end with <CRLF>.<CRLF>\r\n",
            b"250 2.0.0 Queued mail for delivery\r\n",
            b"221 2.0.0 Bye\r\n",
        ]
        mock_sock.recv.side_effect = responses

        tester = SMTPTester("10.0.0.1")
        status = tester.run_audit("p1@test.local", "p2@test.local", "P2 Name", "target@test.local", "Test Subject", "Test Body")

        self.assertEqual(status, AuditStatus.VULNERABLE)

    @patch("socket.socket")
    def test_run_audit_auth_required(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_socket_cls.return_value = mock_sock

        responses = [
            b"220 mail.corp.local ESMTP\r\n",
            b"250 mail.corp.local\r\n",
            b"530 5.7.57 Must issue a STARTTLS command first\r\n",
            b"221 Bye\r\n",
        ]
        mock_sock.recv.side_effect = responses

        tester = SMTPTester("10.0.0.1")
        status = tester.run_audit("p1@test.local", "p2@test.local", "", "target@test.local", "Sub", "Body")

        self.assertEqual(status, AuditStatus.SECURE_AUTH_REQUIRED)

    @patch("socket.socket")
    def test_run_audit_relay_denied(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_socket_cls.return_value = mock_sock

        responses = [
            b"220 mail.corp.local ESMTP\r\n",
            b"250 mail.corp.local\r\n",
            b"250 Sender OK\r\n",
            b"550 5.7.1 Unable to relay\r\n",
            b"221 Bye\r\n",
        ]
        mock_sock.recv.side_effect = responses

        tester = SMTPTester("10.0.0.1")
        status = tester.run_audit("p1@test.local", "p2@test.local", "", "target@test.local", "Sub", "Body")

        self.assertEqual(status, AuditStatus.SECURE_RELAY_DENIED)


if __name__ == "__main__":
    unittest.main()
