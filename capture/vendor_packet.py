"""Decoder for the Transight "$...*" packet format (Shade_energy_packet_structure.xlsx).

Layout, confirmed against real captures from IMEI 860710082028344:
  header (10 bytes, bit-packed, most significant bit first)
    '$' 8 | data length 12 | packet count 5 | IMEI 50 | packet type 5
  data   (data-length bytes)
  tail   '*' + XOR of every byte between '$' and '*'
The telemetry sheet's bit ranges are the correct ones; the CAN sheet's are off by one.

Usage: python3 vendor_packet.py <pcap files...>   decodes every packet sent to port 1883
Standard library only.
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

HEADER_LEN = 10
TELEMETRY_RECORD_BYTES = 59  # 472 bits; the sheet's "55 bytes" label is wrong
PACKET_TYPES = {0: "device_info", 1: "telemetry", 2: "ota", 3: "error", 4: "device_config", 5: "ip_config", 6: "can"}
OPERATORS = {0: "unknown", 1: "BSNL", 2: "VI", 3: "Airtel", 4: "JIO"}

# (name, bits) in transmission order, from the TELEMETRY PACKET sheet.
TELEMETRY_FIELDS = [
    ("live", 1), ("frame", 16), ("alert_id", 5), ("operator", 4), ("signal", 5),
    ("mcc", 10), ("mnc", 10), ("cell_id", 16), ("lac", 16),
    ("gps_fix", 1), ("lat_raw", 29), ("south", 1), ("lon_raw", 29), ("west", 1),
    ("cog_raw", 16), ("satellites", 6), ("hdop_raw", 10), ("pdop_raw", 10), ("speed_raw", 15), ("alt_raw", 15),
    ("power", 1), ("ignition", 1), ("immobilizer", 1), ("movement", 1), ("tamper", 1),
    ("supply_raw", 10), ("int_batt_raw", 6),
    ("fuel1_status", 1), ("fuel1_pct_raw", 10), ("fuel1_value", 16),
    ("fuel2_status", 1), ("fuel2_pct_raw", 10), ("fuel2_value", 16),
    ("fuel3_status", 1), ("fuel3_pct_raw", 10), ("fuel3_value", 16),
    ("ain1_raw", 10), ("ain2_raw", 10), ("din1", 1), ("din2", 1), ("dout1", 1), ("dout2", 1),
    ("t1_status", 1), ("t1_raw", 12), ("t2_status", 1), ("t2_raw", 12), ("t3_status", 1), ("t3_raw", 12),
    ("humidity", 7), ("odo_mode", 1), ("odometer_m", 35), ("timestamp", 32), ("tz", 8), ("reserved", 8),
]
assert sum(n for _, n in TELEMETRY_FIELDS) == TELEMETRY_RECORD_BYTES * 8

DEVICE_INFO_FIELDS = [
    ("iccid", 20), ("vid", 4), ("cell_fw_name", 5), ("cell_fw_version", 10), ("cell_fw_build", 5),
    ("mcu_app_name", 5), ("mcu_app_version", 10), ("mcu_app_build", 5),
    ("mcu_btl_name", 5), ("mcu_btl_version", 10), ("mcu_btl_build", 5), ("vehicle_no", 10), ("hw_info", 11),
]


def bits(data: bytes, start: int, length: int) -> int:
    return (int.from_bytes(data, "big") >> (len(data) * 8 - start - length)) & ((1 << length) - 1)


def signed(value: int, width: int) -> int:
    return value - (1 << width) if value & (1 << (width - 1)) else value


def utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class Packet:
    imei: int
    type: int
    count: int
    data: bytes
    crc_ok: bool
    raw: bytes
    records: list[dict] = field(default_factory=list)

    @property
    def type_name(self) -> str:
        return PACKET_TYPES.get(self.type, f"type{self.type}")


def split_stream(stream: bytes) -> tuple[list[Packet], bytes]:
    """Cut a TCP stream into packets using each header's length field. Returns (packets, leftover)."""
    packets, i = [], 0
    while i + HEADER_LEN + 2 <= len(stream) and stream[i] == 0x24:
        head = stream[i : i + HEADER_LEN]
        length = bits(head, 8, 12)
        end = i + HEADER_LEN + length + 2
        if end > len(stream) or stream[end - 2] != 0x2A:
            break
        crc = 0
        for b in stream[i + 1 : end - 2]:
            crc ^= b
        packets.append(Packet(
            imei=bits(head, 25, 50), type=bits(head, 75, 5), count=bits(head, 20, 5),
            data=stream[i + HEADER_LEN : end - 2], crc_ok=crc == stream[end - 1], raw=stream[i:end],
        ))
        i = end
    return packets, stream[i:]


def decode_telemetry(data: bytes) -> list[dict]:
    records = []
    for n in range(len(data) // TELEMETRY_RECORD_BYTES):
        chunk = data[n * TELEMETRY_RECORD_BYTES : (n + 1) * TELEMETRY_RECORD_BYTES]
        v, pos = {}, 0
        for name, width in TELEMETRY_FIELDS:
            v[name] = bits(chunk, pos, width)
            pos += width
        records.append({
            "time_utc": utc(v["timestamp"]), "live": v["live"], "frame": v["frame"],
            "operator": OPERATORS.get(v["operator"], v["operator"]), "signal": v["signal"],
            "mcc": v["mcc"], "mnc": v["mnc"], "gps_fix": v["gps_fix"], "satellites": v["satellites"],
            "lat": round((-1 if v["south"] else 1) * v["lat_raw"] / 1e6, 6),
            "lon": round((-1 if v["west"] else 1) * v["lon_raw"] / 1e6, 6),
            "speed_kmh": v["speed_raw"] / 100, "altitude_m": v["alt_raw"] / 10,
            "power": v["power"], "ignition": v["ignition"], "movement": v["movement"], "tamper": v["tamper"],
            "supply_v": v["supply_raw"] / 10, "internal_batt_v": v["int_batt_raw"] / 10,
            "temp1_c": signed(v["t1_raw"], 12) / 10 if v["t1_status"] else None,
            "odometer_m": v["odometer_m"], "tz_quarter_hours": signed(v["tz"], 8),
        })
    return records


def decode_device_info(data: bytes) -> list[dict]:
    out, pos = {"time_utc": utc(int.from_bytes(data[:4], "big")), "tz_quarter_hours": signed(data[4], 8)}, 5
    for name, size in DEVICE_INFO_FIELDS:
        out[name] = data[pos : pos + size].decode("ascii", "replace").rstrip("\x00 ")
        pos += size
    return [out]


def decode_can(data: bytes) -> list[dict]:
    """CAN packet: time 32, tz 8, frame count 8, then per frame CAN ID 32 + DLC 8 + data."""
    ts, tz, count, pos, frames = int.from_bytes(data[:4], "big"), signed(data[4], 8), data[5], 6, []
    for _ in range(count):
        can_id = int.from_bytes(data[pos : pos + 4], "big")
        dlc = data[pos + 4]
        frames.append({"time_utc": utc(ts), "tz_quarter_hours": tz, "can_id": f"0x{can_id:08X}",
                       "dlc": dlc, "data": data[pos + 5 : pos + 5 + dlc].hex()})
        pos += 5 + dlc
    return frames


DECODERS = {0: decode_device_info, 1: decode_telemetry, 6: decode_can}


def decode(packet: Packet) -> Packet:
    if packet.type in DECODERS:
        packet.records = DECODERS[packet.type](packet.data)
    return packet


def main(paths: list[str]) -> None:
    from pcap_packets import PORT, read_pcap

    streams: dict[str, bytes] = {}
    for path in sorted(paths):
        for _, src, _, dst_port, payload in read_pcap(path):
            if dst_port == PORT and payload:
                streams[src] = streams.get(src, b"") + payload

    packets, leftovers, mqtt = [], 0, 0
    for data in streams.values():
        if data[:1] == b"\x10":
            mqtt += 1
            continue
        found, rest = split_stream(data)
        packets += [decode(p) for p in found]
        leftovers += bool(rest) and data[:1] == b"$"

    print(f"connections: {len(streams)} ({mqtt} MQTT, {len(streams) - mqtt} other)")
    print(f"vendor packets decoded: {len(packets)}  CRC ok: {sum(p.crc_ok for p in packets)}  "
          f"streams with undecodable remainder: {leftovers}")
    print("by IMEI and type:", dict(Counter((p.imei, p.type_name) for p in packets)))

    tele = [r | {"imei": p.imei} for p in packets if p.type == 1 and p.crc_ok for r in p.records]
    if tele:
        tele.sort(key=lambda r: r["time_utc"])
        frames = [r["frame"] for r in tele if r["live"]]
        print(f"telemetry records: {len(tele)} ({sum(r['live'] for r in tele)} live, "
              f"{len(tele) - sum(r['live'] for r in tele)} history)  {tele[0]['time_utc']} .. {tele[-1]['time_utc']} UTC")
        print(f"  frame numbers {min(frames)}..{max(frames)}, increasing: {frames == sorted(frames)}")
        for key in ("gps_fix", "satellites", "signal", "supply_v", "internal_batt_v", "power", "ignition", "movement", "lat", "lon"):
            print(f"  {key:16s} values seen: {sorted(Counter(r[key] for r in tele).items())[:8]}")
        with open("telemetry_decoded.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(tele[0]))
            w.writeheader()
            w.writerows(tele)
        print("  wrote telemetry_decoded.csv")
    infos = {tuple(r.items()) for p in packets if p.type == 0 and p.crc_ok for r in p.records}
    print(f"distinct device-info contents (ignoring time): "
          f"{len({tuple(kv for kv in i if kv[0] != 'time_utc') for i in infos})}")
    for p in packets:
        if not p.crc_ok:
            print(f"CRC mismatch: {p.type_name} {len(p.raw)} bytes {p.raw.hex()}")


if __name__ == "__main__":
    main(sys.argv[1:] or ["/var/lib/lte-pcap/port1883.pcap00"])
