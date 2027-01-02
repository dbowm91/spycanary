# Offline packet metadata

For an authorized existing **classic Ethernet PCAP** file (not a live
interface), install a trusted local `tcpdump` and run:

```sh
python3 pipeline/packet_evidence.py authorized.pcap
```

The command writes a JSON report to stdout, or a generic nonzero refusal
to stderr. It does not capture packets, resolve names, contact destinations,
invoke a shell, execute the subject, or decrypt traffic. Run only on a
capture you are entitled to inspect, using a patched trusted decoder.

The adapter calls `tcpdump -nn -t -q -r -`, reads numeric abbreviated
packet descriptions, and immediately reduces endpoints to address classes.
It uses three additional fixed IPv4 TCP filters for SYN without ACK, SYN
with ACK and RST packet counts (not unique connection attempts or accepted
connections). The local executable is resolved from PATH; the report
records its tcpdump and libpcap versions. Tested with Apple tcpdump
4.99.1 (Apple version 158), libpcap 1.10.1, on macOS ARM64. The matching
[upstream tcpdump manual](https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.1/tcpdump.1.in)
documents offline file input, numerical addresses and abbreviated output.
Other versions and operating systems have not yet been qualified.

The report includes the capture SHA-256, packet framing count, the number
of capture records with snapshot truncation, classified TCP/UDP packet
counts, and distinct bidirectional five-tuples aggregated into protocol,
address classes and port hints. No raw address, port number, packet bytes,
DNS name, timestamp, sequence number or arbitrary tool output is emitted.
A five-tuple is not a unique session identifier; port hints are not
application protocol identification. Port 53 is potential DNS traffic,
not proof of a DNS query, response or resolution. Port 443 is a hint
only, not a TLS/QUIC handshake, SNI, plaintext or privacy verdict.

Only the ordinary IP/IPv6 TCP/UDP output grammar is classified. Other
protocols or unrecognized decoder output remain unclassified and lead to a
partial status. IPv4 TCP flag filters do not establish flag coverage on
IPv6, encapsulated or fragmented traffic. A report with all packet lines
classified only describes supported metadata in the supplied file, never
complete runtime or capture coverage. Capture loss, process attribution,
socket outcome, DNS resolution, data transfer and privacy remain
unknown/not established. In particular the absence of classified packets
does not demonstrate absence of telemetry.

Limits: 2 MiB input, 2,048 packet records, 512 KiB per decoder output
pipe, and ten seconds per subprocess. Other link types, PCAPNG,
nonregular or symlink paths, and invalid framing are refused. The capture
is read once into a bounded byte snapshot; an anonymous/unlinked POSIX
temporary file is used as seekable decoder stdin and closed after each
invocation (required by the tested Apple's libpcap implementation).
No tool output or packet payload is persisted by this adapter. This is an
offline metadata adapter, not a validated sandbox for malformed or hostile
capture parsing.

Local smoke qualification:

```sh
python3 tests/test_packet_evidence.py
```

This constructs only one harmless offline Ethernet PCAP from documentation
IP addresses and a reserved example name. Tests check actual tool output:
three TCP packets (one SYN and one SYN/ACK), two UDP port-53 packets, two
bidirectional flow hints, no raw address/name/ephemeral port disclosure,
and refusal of the same capture with a missing byte. No packets are sent
and no other captures are accessed.
