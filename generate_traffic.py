#!/usr/bin/env python3
"""Generate a tiny, harmless PCAP for the Suricata offline practice lab."""
import socket
import struct
import time
from pathlib import Path

OUT = Path(__file__).with_name("traffic.pcap")
CLIENT = "10.10.0.10"
SERVER = "10.10.0.20"


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    words = struct.unpack("!%dH" % (len(data) // 2), data)
    total = sum(words)
    total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def ip_bytes(addr):
    return socket.inet_aton(addr)


def frame(src, dst, proto, payload, ident):
    src_b, dst_b = ip_bytes(src), ip_bytes(dst)
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                      0x4000, 64, proto, 0, src_b, dst_b)
    ip_sum = checksum(ip0)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                         0x4000, 64, proto, ip_sum, src_b, dst_b)
    # Locally administered, documentation-only MAC addresses.
    src_mac = b"\x02\x00\x00\x00\x00\x10" if src == CLIENT else b"\x02\x00\x00\x00\x00\x20"
    dst_mac = b"\x02\x00\x00\x00\x00\x20" if dst == SERVER else b"\x02\x00\x00\x00\x00\x10"
    return dst_mac + src_mac + b"\x08\x00" + ip_hdr + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", ident=1):
    offset_flags = (5 << 12) | flags
    hdr0 = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 65535, 0, 0)
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, len(hdr0) + len(payload))
    csum = checksum(pseudo + hdr0 + payload)
    hdr = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 65535, csum, 0)
    return frame(src, dst, 6, hdr + payload, ident)


def dns_query():
    name = b"".join(bytes((len(label),)) + label.encode() for label in "demo.local".split(".")) + b"\0"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    udp0 = struct.pack("!HHHH", 53000, 53, 8 + len(dns), 0)
    pseudo = ip_bytes(CLIENT) + ip_bytes(SERVER) + struct.pack("!BBH", 0, 17, len(udp0) + len(dns))
    csum = checksum(pseudo + udp0 + dns)
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns), csum or 0xffff)
    return frame(CLIENT, SERVER, 17, udp + dns, 10)


def packets():
    # DNS lookup for a reserved .local training name.
    yield dns_query()
    # Complete TCP handshake followed by a single harmless mock HTTP request.
    yield tcp(CLIENT, SERVER, 51514, 80, 1000, 0, 0x002, ident=20)
    yield tcp(SERVER, CLIENT, 80, 51514, 5000, 1001, 0x012, ident=21)
    yield tcp(CLIENT, SERVER, 51514, 80, 1001, 5001, 0x010, ident=22)
    request = b"GET /admin?lab=1 HTTP/1.1\r\nHost: training.local\r\nUser-Agent: Suricata-Practice-Lab\r\nConnection: close\r\n\r\n"
    yield tcp(CLIENT, SERVER, 51514, 80, 1001, 5001, 0x018, request, ident=23)
    yield tcp(SERVER, CLIENT, 80, 51514, 5001, 1001 + len(request), 0x010, ident=24)
    # A SYN-only connection attempt to the mock SSH service (no credentials/data).
    yield tcp(CLIENT, SERVER, 51515, 22, 7000, 0, 0x002, ident=30)


def main():
    now = int(time.time())
    with OUT.open("wb") as f:
        # Classic PCAP, little-endian, Ethernet link type.
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, packet in enumerate(packets()):
            f.write(struct.pack("<IIII", now + i, 0, len(packet), len(packet)))
            f.write(packet)
    print(f"Wrote {OUT.name} ({OUT.stat().st_size} bytes; 7 synthetic packets).")


if __name__ == "__main__":
    main()
