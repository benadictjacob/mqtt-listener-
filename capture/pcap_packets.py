"""Pull the bytes LTE modules sent to port 1883 out of tcpdump captures.

The broker drops connections that do not start with an MQTT CONNECT, so raw
"$...*" packets never reach the capture worker. tcpdump still sees them on the
wire; this reassembles each client connection's payload and, where it looks
like a vendor packet, decodes the header and checks the XOR CRC.

Usage (on the server): sudo python3 pcap_packets.py /var/lib/lte-pcap/port1883.pcap*
Standard library only.
"""

from __future__ import annotations

import struct
import sys
from collections import OrderedDict
from datetime import datetime, timezone

PORT = 1883
PACKET_TYPES = {0: "device info", 1: "telemetry", 2: "OTA", 3: "error", 4: "device config", 5: "IP config", 6: "CAN"}


def link_header_length(linktype: int) -> int:
    return {1: 14, 113: 16, 276: 20}.get(linktype, -1)  # Ethernet, Linux SLL, Linux SLL2


def read_pcap(path: str):
    """Yield (timestamp, src, dst, tcp_payload) for IPv4 TCP packets."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        else:
            raise ValueError(f"{path}: not a pcap file")
        _, _, _, _, _, linktype = struct.unpack(endian + "HHiIII", f.read(20))
        skip = link_header_length(linktype)
        if skip < 0:
            raise ValueError(f"{path}: unsupported link type {linktype}")
        while header := f.read(16):
            sec, usec, caplen, _ = struct.unpack(endian + "IIII", header)
            frame = f.read(caplen)
            ip = frame[skip:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
                continue
            # Trim to the IP total length: short Ethernet frames carry padding after it.
            ip = ip[: struct.unpack(">H", ip[2:4])[0]]
            ihl = (ip[0] & 0x0F) * 4
            tcp = ip[ihl:]
            src_port, dst_port = struct.unpack(">HH", tcp[:4])
            payload = tcp[(tcp[12] >> 4) * 4:]
            src = f"{'.'.join(map(str, ip[12:16]))}:{src_port}"
            dst = f"{'.'.join(map(str, ip[16:20]))}:{dst_port}"
            yield sec + usec / 1e6, src, dst, dst_port, payload


def bits(data: bytes, start: int, length: int) -> int:
    """Big-endian, most-significant-bit-first field from a byte string."""
    return (int.from_bytes(data, "big") >> (len(data) * 8 - start - length)) & ((1 << length) - 1)


def describe(packet: bytes) -> list[str]:
    if len(packet) < 12 or packet[0] != 0x24:
        return ["  not a $-packet (first byte 0x%02x)" % packet[0] if packet else "  empty"]
    head = packet[:10]
    lines = []
    # The telemetry sheet's layout (IMEI at bits 25-74) and the CAN sheet's (24-74) differ by one bit; show both.
    for label, length_at, count_at, imei_at in (("telemetry-sheet layout", 8, 20, 25), ("CAN-sheet layout", 8, 19, 24)):
        length = bits(head, length_at, 12)
        imei = bits(head, imei_at, 50)
        ptype = bits(head, 75, 5)
        count = bits(head, count_at, 5)
        lines.append(
            f"  {label}: data length={length} packets={count} IMEI={imei} "
            f"type={ptype} ({PACKET_TYPES.get(ptype, '?')})"
        )
    star = packet.find(b"*", 10)
    if star != -1 and star + 1 < len(packet):
        crc = 0
        for b in packet[1:star]:
            crc ^= b
        ok = "OK" if crc == packet[star + 1] else f"MISMATCH (computed 0x{crc:02x})"
        lines.append(f"  '*' at byte {star}, CRC byte 0x{packet[star + 1]:02x}: {ok}")
    else:
        lines.append("  no '*' tail found")
    return lines


def mqtt_string(data: bytes, i: int) -> tuple[str, int]:
    n = struct.unpack(">H", data[i : i + 2])[0]
    return data[i + 2 : i + 2 + n].decode("utf-8", "replace"), i + 2 + n


def describe_mqtt_connect(data: bytes) -> list[str]:
    """Decode an MQTT CONNECT. The password is shown masked except its length and ends."""
    try:
        i, remaining, shift = 1, 0, 0
        while True:  # variable-length "remaining length"
            b = data[i]
            remaining |= (b & 0x7F) << shift
            i, shift = i + 1, shift + 7
            if not b & 0x80:
                break
        proto, i = mqtt_string(data, i)
        level, flags = data[i], data[i + 1]
        keepalive = struct.unpack(">H", data[i + 2 : i + 4])[0]
        i += 4
        if level == 5:  # MQTT 5 properties block
            plen, shift = 0, 0
            while True:
                b = data[i]
                plen |= (b & 0x7F) << shift
                i, shift = i + 1, shift + 7
                if not b & 0x80:
                    break
            i += plen
        client_id, i = mqtt_string(data, i)
        if flags & 0x04:  # will flag: will properties (v5), topic, payload
            _, i = mqtt_string(data, i)
            _, i = mqtt_string(data, i)
        username = password = None
        if flags & 0x80:
            username, i = mqtt_string(data, i)
        if flags & 0x40:
            password, i = mqtt_string(data, i)
        masked = (
            None if password is None
            else f"{password[:2]}…{password[-2:]} ({len(password)} chars)" if len(password) > 4
            else f"({len(password)} chars)"
        )
        versions = {3: "3.1", 4: "3.1.1", 5: "5.0"}
        return [
            f"  MQTT CONNECT: protocol={proto} v{versions.get(level, level)} keepalive={keepalive}s "
            f"clean_session={bool(flags & 0x02)}",
            f"  client_id={client_id!r} username={username!r} password={masked}",
        ]
    except (IndexError, struct.error):
        return ["  MQTT CONNECT (truncated)"]


def main(paths: list[str]) -> None:
    streams: "OrderedDict[str, dict]" = OrderedDict()
    for path in sorted(paths):
        for ts, src, dst, dst_port, payload in read_pcap(path):
            if dst_port != PORT or not payload:
                continue
            s = streams.setdefault(src, {"first": ts, "data": b""})
            s["data"] += payload
    if not streams:
        print("No client payloads to port 1883 captured yet.")
        return
    for src, s in streams.items():
        when = datetime.fromtimestamp(s["first"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        data = s["data"]
        kind = "MQTT" if data[0] == 0x10 else "raw"
        print(f"{when}  from {src}  {len(data)} bytes  [{kind}]")
        print(f"  hex: {data.hex()}")
        for line in describe_mqtt_connect(data) if kind == "MQTT" else describe(data):
            print(line)


if __name__ == "__main__":
    main(sys.argv[1:] or ["/var/lib/lte-pcap/port1883.pcap00"])
