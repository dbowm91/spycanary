"""One harmless generated PCAP, exercised by the actual offline tcpdump CLI."""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    number = sum(struct.unpack(f"!{len(data)//2}H", data))
    number = (number & 65535) + (number >> 16)
    number = (number & 65535) + (number >> 16)
    return ~number & 65535


def ipv4(src, dst, proto, body):
    a, b = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0, a, b)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return b"\x02"*6 + b"\x04"*6 + b"\x08\x00" + header + body


def tcp(src, dst, sp, dp, flags):
    a, b = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    header = struct.pack("!HHIIBBHHH", sp, dp, 1, 1, 0x50, flags, 1024, 0, 0)
    pseudo = a + b + struct.pack("!BBH", 0, 6, len(header))
    header = header[:16] + struct.pack("!H", checksum(pseudo + header)) + header[18:]
    return ipv4(src, dst, 6, header)


def udp(src, dst, sp, dp, data):
    return ipv4(src, dst, 17, struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data)


def fixture():
    # RFC 5737 documentation addresses and a reserved .invalid name. Never sent.
    a, b, c = "192.0.2.9", "198.51.100.20", "203.0.113.53"
    query = (struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0)
             + b"\x0bcanary-test\x07invalid\x00" + struct.pack("!HH", 1, 1))
    response = struct.pack("!HHHHHH", 7, 0x8183, 1, 0, 0, 0) + query[12:]
    frames = [
        tcp(a, b, 50000, 443, 2), tcp(b, a, 443, 50000, 18),
        tcp(a, b, 50000, 443, 16), udp(a, c, 51000, 53, query),
        udp(c, a, 53, 51000, response),
    ]
    return struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<IIII", i + 1, 0, len(frame), len(frame)) + frame
        for i, frame in enumerate(frames)
    )


@unittest.skipUnless(os.name == "posix" and shutil.which("tcpdump"), "requires local tcpdump")
class PacketEvidence(unittest.TestCase):
    def test_actual_offline_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "synthetic.pcap"
            raw = fixture()
            capture.write_bytes(raw)
            args = [sys.executable, str(ROOT / "pipeline/packet_evidence.py"), str(capture)]
            run = subprocess.run(args, capture_output=True, timeout=60, check=True)
            doc = json.loads(run.stdout)
            self.assertEqual(doc["coverage"]["packets"], 5)
            self.assertEqual(doc["coverage"]["decoder_status"], "all_packet_lines_classified")
            self.assertEqual(doc["coverage"]["capture_loss"], "unknown")
            self.assertEqual(doc["coverage"]["process_attribution"], "not_established")
            self.assertEqual(doc["connection_outcome"], "not_established")
            self.assertEqual(doc["dns_resolution"], "not_established")
            self.assertEqual(doc["privacy_verdict"], "not_established")
            self.assertEqual(doc["data_transfer"], "not_established")
            self.assertEqual(doc["ipv4_tcp_flag_packets"],
                             {"syn_without_ack": 1, "syn_with_ack": 1, "reset": 0})
            self.assertEqual(
                [(r["protocol"], r["packets"], r["distinct_bidirectional_flows"],
                  r["endpoint_classes"], r["service_port_hint"]) for r in doc["observations"]],
                [("tcp", 3, 1, ["documentation", "documentation"], "web_tls_or_quic_port_443"),
                 ("udp", 2, 1, ["documentation", "documentation"], "dns_port_53")],
            )
            for private in (b"192.0.2.9", b"198.51.100.20", b"203.0.113.53", b"canary-test",
                            b"invalid", b"50000", b"51000"):
                self.assertNotIn(private, run.stdout + run.stderr)
            # Same fixed capture with a missing final byte is refused, no report.
            capture.write_bytes(raw[:-1])
            malformed = subprocess.run(args, capture_output=True, timeout=60)
            self.assertNotEqual(malformed.returncode, 0)
            self.assertEqual(malformed.stdout, b"")

    def test_actual_zero_payload_loopback_pair(self):
        addr = "127.0.0.1"
        marker = udp(addr, addr, 49153, 24680, b"")
        syn = tcp(addr, addr, 49152, 24680, 2)
        rst = tcp(addr, addr, 24680, 49152, 20)
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "synthetic.pcap"
            for frames, expected_tcp in (([marker], 0), ([syn, rst, marker], 2)):
                raw = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 96, 1) + b"".join(
                    struct.pack("<IIII", i + 1, 0, len(frame), len(frame)) + frame
                    for i, frame in enumerate(frames)
                )
                capture.write_bytes(raw)
                run = subprocess.run([sys.executable, str(ROOT / "pipeline/packet_evidence.py"), str(capture)],
                                     capture_output=True, timeout=60, check=True)
                doc = json.loads(run.stdout)
                self.assertEqual(doc["coverage"]["decoder_status"], "all_packet_lines_classified")
                self.assertEqual(doc["coverage"]["packets"], len(frames))
                self.assertEqual(doc["ipv4_tcp_flag_packets"],
                                 {"syn_without_ack": expected_tcp // 2, "syn_with_ack": 0,
                                  "reset": expected_tcp // 2})
                self.assertEqual({row["protocol"]: row["packets"] for row in doc["observations"]},
                                 {"udp": 1, **({"tcp": 2} if expected_tcp else {})})
                self.assertNotIn(b"127.0.0.1", run.stdout + run.stderr)

    def test_decoder_exit_is_categorical(self):
        spec = importlib.util.spec_from_file_location("packet_evidence", ROOT / "pipeline/packet_evidence.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for message, code, category in (
            (b"Permission denied: /private/marker", 1, "permission_denied"),
            (b"Couldn't find user 'private-account'", 1, "drop_user_unavailable"),
            (b"capng_change_id(): return -4", 1, "drop_identity_failed"),
            (b"private-account", -9, "terminated"),
            (b"unrecognized private data", 2, "other_exit"),
        ):
            error = module.DecoderExit(code, message)
            self.assertEqual(str(error), f"decoder {category} (exit {code})")



if __name__ == "__main__":
    unittest.main()
