import contextlib
import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from portscanner.cli import main
from portscanner.scanner import identify, is_local_target, parse_ports, scan_port


@contextlib.contextmanager
def server(greeting=b"", reply=b""):
    """A one-connection server on this computer."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        with contextlib.suppress(OSError):
            conn, _ = listener.accept()
            with conn:
                if greeting:
                    conn.sendall(greeting)
                if conn.recv(200) and reply:
                    conn.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()
        thread.join(2)


class ParsePortsTest(unittest.TestCase):
    def test_lists_and_ranges(self):
        self.assertEqual(parse_ports("80, 22,20-22"), [20, 21, 22, 80])

    def test_rejects_bad_input(self):
        for bad in ("", "abc", "0", "65536", "90-80", "1-", "-5"):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_ports(bad)


class ScanTest(unittest.TestCase):
    def test_open_port_with_greeting(self):
        with server(greeting=b"SSH-2.0-Test\x1b[31m\r\n") as port:
            result = scan_port("127.0.0.1", port, 1, banner=True)
        self.assertEqual((result.state, result.service, result.banner), ("open", "ssh", "SSH-2.0-Test[31m"))

    def test_http_probe(self):
        with server(reply=b"HTTP/1.0 200 OK\r\n\r\n") as port:
            self.assertEqual(scan_port("127.0.0.1", port, 0.3, banner=True).service, "http")

    def test_closed_port(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
        self.assertEqual(scan_port("127.0.0.1", port, 1).state, "closed")

    def test_identify_falls_back_to_port(self):
        self.assertEqual(identify(65000, ""), "unknown")


class SafetyTest(unittest.TestCase):
    def test_local_targets(self):
        self.assertTrue(is_local_target("192.168.1.5"))
        self.assertTrue(is_local_target("::1"))
        self.assertFalse(is_local_target("8.8.8.8"))

    def test_public_target_needs_confirmation(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            main(["8.8.8.8", "-p", "53"])
        self.assertIn("written permission", err.getvalue())


class ReportTest(unittest.TestCase):
    def test_json_report(self):
        with server(greeting=b"hi\n") as port, tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["127.0.0.1", "-p", str(port), "-o", str(path)]), 0)
            self.assertEqual(json.loads(path.read_text())["results"][0]["state"], "open")


if __name__ == "__main__":
    unittest.main()
