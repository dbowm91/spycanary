"""Summarize authorized offline Ethernet PCAP metadata with tcpdump, not payloads."""
import argparse
from collections import Counter
import hashlib
import ipaddress
import json
import os
import re
import selectors
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

MAX_CAPTURE_BYTES = 2 * 1024 * 1024
MAX_PACKETS = 2048
MAX_TOOL_BYTES = 512 * 1024
TOOL_SECONDS = 10
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
LINE = re.compile(
    r"^(IP|IP6) ([0-9a-fA-F:.]+) > ([0-9a-fA-F:.]+): "
    r"(?:tcp ([0-9]{1,10})|UDP, length ([0-9]{1,10}))$"
)
VERSION = re.compile(rb"^tcpdump version ([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:[^\r\n]*)$", re.M)
PCAP_VERSION = re.compile(rb"^libpcap version ([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:[^\r\n]*)$", re.M)
FILTERS = {
    "syn_without_ack": "ip and tcp[13] & 0x12 = 0x02",
    "syn_with_ack": "ip and tcp[13] & 0x12 = 0x12",
    "reset": "ip and tcp[13] & 0x04 != 0",
}


class EvidenceError(ValueError):
    pass


class DecoderExit(EvidenceError):
    def __init__(self, code, stderr):
        # Classify bounded output; never disclose tool text, paths or packets.
        error = stderr.lower()
        if code < 0:
            category = "terminated"
        elif b"permission denied" in error or b"operation not permitted" in error:
            category = "permission_denied"
        elif b"couldn't find user" in error:
            category = "drop_user_unavailable"
        elif b"couldn't change to" in error or b"capng_change_id" in error:
            category = "drop_identity_failed"
        elif b"truncated" in error or b"unknown file format" in error:
            category = "invalid_capture"
        else:
            category = "other_exit"
        self.category = category
        self.code = code
        super().__init__(f"decoder {category} (exit {code})")


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def read_capture(path):
    # POSIX only. A regular file, not a pipe/device or symlink.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_CAPTURE_BYTES,
                "unsupported capture file")
        raw = file.read(MAX_CAPTURE_BYTES + 1)
    require(len(raw) <= MAX_CAPTURE_BYTES, "capture byte limit")
    return raw


def framing(raw):
    require(24 <= len(raw) <= MAX_CAPTURE_BYTES and raw[:4] in MAGIC,
            "unsupported classic PCAP")
    order, unit = MAGIC[raw[:4]]
    major, minor, _, _, snaplen, link = struct.unpack_from(order + "HHIIII", raw, 4)
    require((major, minor) == (2, 4) and link == 1 and 0 < snaplen <= 262144,
            "unsupported PCAP profile")
    offset, packets, truncated = 24, 0, 0
    while offset < len(raw):
        require(len(raw) - offset >= 16, "truncated PCAP record header")
        _, fraction, included, original = struct.unpack_from(order + "IIII", raw, offset)
        offset += 16
        require(fraction < unit and included <= min(original, snaplen, len(raw) - offset),
                "invalid PCAP record length")
        packets += 1
        require(packets <= MAX_PACKETS, "packet count limit")
        truncated += included < original
        offset += included
    return {"packets": packets, "snapshot_truncated_packets": truncated,
            "link_type": "ethernet"}


def bounded_call(argv, raw=b""):
    """Feed a private seekable snapshot to the offline decoder, bound its pipes."""
    deadline = time.monotonic() + TOOL_SECONDS
    # Apple's libpcap cannot read our classic capture from a pipe. A
    # TemporaryFile is anonymous/unlinked on POSIX and is closed on return.
    with tempfile.TemporaryFile() as capture:
        capture.write(raw)
        capture.seek(0)
        with subprocess.Popen(
            argv, stdin=capture, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        ) as proc:
            output = {proc.stdout: bytearray(), proc.stderr: bytearray()}
            try:
                with selectors.DefaultSelector() as sel:
                    for stream in output:
                        os.set_blocking(stream.fileno(), False)
                        sel.register(stream, selectors.EVENT_READ)
                    while sel.get_map():
                        wait = deadline - time.monotonic()
                        require(wait > 0, "decoder timeout")
                        events = sel.select(wait)
                        require(events, "decoder timeout")
                        for key, _ in events:
                            stream = key.fileobj
                            try:
                                block = os.read(stream.fileno(), 65536)
                            except BlockingIOError:
                                continue
                            if not block:
                                sel.unregister(stream)
                            else:
                                target = output[stream]
                                require(len(target) + len(block) <= MAX_TOOL_BYTES,
                                        "decoder output limit")
                                target.extend(block)
                code = proc.wait(timeout=max(0, deadline - time.monotonic()))
                if code != 0:
                    raise DecoderExit(code, bytes(output[proc.stderr]))
                return bytes(output[proc.stdout]), bytes(output[proc.stderr])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def tool_version(tool):
    out, err = bounded_call([tool, "--version"])
    combined = out + b"\n" + err
    match = VERSION.search(combined)
    library = PCAP_VERSION.search(combined)
    require(match is not None and library is not None, "unrecognized decoder version")
    return {"tool": "tcpdump", "version": match[1].decode("ascii"),
            "libpcap_version": library[1].decode("ascii")}


DOC_NETS = tuple(ipaddress.ip_network(net) for net in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
PRIVATE_NETS = tuple(ipaddress.ip_network(net) for net in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


def address_class(address):
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if address.is_multicast:
        return "multicast"
    if any(address in net for net in DOC_NETS):
        return "documentation"
    if any(address in net for net in PRIVATE_NETS):
        return "private"
    return "global" if address.is_global else "other"


def endpoint(value, version):
    host, port = value.rsplit(".", 1)
    require(port.isascii() and port.isdecimal() and len(port) <= 5 and int(port) <= 65535,
            "invalid endpoint")
    addr = ipaddress.ip_address(host)
    require(addr.version == version, "address family mismatch")
    return addr, int(port)


def service(a, b):
    ports = {a[1], b[1]}
    if 53 in ports:
        return "dns_port_53"
    if 443 in ports:
        return "web_tls_or_quic_port_443"
    if 80 in ports:
        return "web_port_80"
    return "other_port"


def decode(tool, raw, expression=None):
    argv = [tool, "-nn", "-t", "-q", "-r", "-"]
    if expression:
        argv.append(expression)
    out, err = bounded_call(argv, raw)
    lines = out.decode("ascii", errors="replace").splitlines()
    require(len(lines) <= MAX_PACKETS, "decoder packet line limit")
    packets = []
    for line in lines:
        match = LINE.fullmatch(line)
        if match is None:
            continue
        family, src, dst, tcp_len, _ = match.groups()
        version = 4 if family == "IP" else 6
        try:
            a, b = endpoint(src, version), endpoint(dst, version)
        except ValueError:
            continue
        packets.append((family, "tcp" if tcp_len is not None else "udp", a, b))
    # Normal stderr has one savefile header. Never emit arbitrary tool text.
    notices = err.splitlines()
    header = bool(notices and notices[0].startswith(b"reading from file -, link-type EN10MB"))
    unexpected = len(notices) - int(header)
    return packets, len(lines), unexpected


def report(raw, tool):
    framed = framing(raw)
    collector = tool_version(tool)
    packets, lines, warnings = decode(tool, raw)
    require(lines <= framed["packets"], "decoder framing mismatch")
    counter, flows = Counter(), {}
    for family, proto, a, b in packets:
        label = (family.lower(), proto, service(a, b),
                 *sorted((address_class(a[0]), address_class(b[0]))))
        counter[label] += 1
        flow = (family, proto, *sorted((a, b)))
        flows[flow] = label
    flow_counts = Counter(flows.values())
    # IPv4 TCP flags only. A SYN/ACK observation is not a socket result.
    flags = {}
    flag_complete = True
    for name, expression in FILTERS.items():
        found, count, extra = decode(tool, raw, expression)
        require(count <= framed["packets"], "filtered decoder framing mismatch")
        valid = sum(family == "IP" and proto == "tcp" for family, proto, _, _ in found)
        flags[name] = valid
        if valid != count or extra:
            flag_complete = False
    complete = (len(packets) == framed["packets"] and lines == framed["packets"] and
                not warnings and not framed["snapshot_truncated_packets"] and flag_complete)
    return {
        "schema_version": 1,
        "source_kind": "offline_packet_capture",
        "capture_sha256": hashlib.sha256(raw).hexdigest(),
        "collector": collector,
        "coverage": {**framed, "decoded_tcp_udp_packets": len(packets),
                     "unclassified_packets": framed["packets"] - len(packets),
                     "decoder_status": "all_packet_lines_classified" if complete else "partial",
                     "capture_loss": "unknown", "process_attribution": "not_established",
                     "ipv4_tcp_flag_filter_status": "parsed" if flag_complete else "partial"},
        "observations": [
            {"family": family, "protocol": proto, "service_port_hint": hint,
             "endpoint_classes": [left, right], "packets": count,
             "distinct_bidirectional_flows": flow_counts[(family, proto, hint, left, right)]}
            for (family, proto, hint, left, right), count in sorted(counter.items())
        ],
        "ipv4_tcp_flag_packets": flags,
        "connection_outcome": "not_established",
        "dns_resolution": "not_established",
        "data_transfer": "not_established",
        "privacy_verdict": "not_established",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", help="authorized existing classic Ethernet PCAP")
    args = parser.parse_args()
    try:
        require(os.name == "posix", "unsupported platform")
        tool = shutil.which("tcpdump")
        require(tool is not None, "tcpdump unavailable")
        result = report(read_capture(args.pcap), os.path.abspath(tool))
    except DecoderExit as error:
        print(f"offline packet evidence refused: {error}", file=sys.stderr)
        return 1
    except (EvidenceError, OSError, subprocess.TimeoutExpired, ValueError):
        print("offline packet evidence refused: invalid input, unsupported decoder, or bounded execution failure",
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
