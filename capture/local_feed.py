"""Feed the LOCAL TCP gateway with vendor-format packets, for checking the dashboard locally.

It invents data. By default it sends only to this PC (127.0.0.1). Sending
elsewhere, e.g. a demo on the test server, needs both --host and --allow-remote:

  python local_feed.py simulate --imei 632161368521375 --racks 4 --count 360 \
      --host 13.63.17.67 --allow-remote

  # Replay the real dongle's stored packets (exported from raw_packets as "type|hex" lines)
  python local_feed.py replay ../captures/dongle_packets.txt

  # A 2-rack battery that discharges and charges, one CAN message every 5 s
  python local_feed.py simulate --imei 860710000000002 --racks 2 --interval 5

The gateway only stores packets whose IMEI is registered as a device, so register
the simulator's IMEI first (see README: local setup).
"""

from __future__ import annotations

import argparse
import math
import socket
import time
from pathlib import Path

from can_signals import MESSAGES, RACK_SHIFT, FAULT_SIGNALS

HOST, PORT = "127.0.0.1", 1883


# --------------------------------------------------------------------------- packets

def _crc(body: bytes) -> int:
    crc = 0
    for b in body:
        crc ^= b
    return crc


def packet(imei: int, ptype: int, data: bytes, count: int = 1) -> bytes:
    """'$' + length(12) + count(5) + IMEI(50) + type(5), data, '*' + XOR checksum."""
    header = ((36 << 72) | (len(data) << 60) | (count << 55) | (imei << 5) | ptype).to_bytes(10, "big")
    return header + data + b"*" + bytes([_crc(header[1:] + data)])


def with_imei(raw: bytes, imei: int) -> bytes:
    """A real packet re-addressed to another IMEI, checksum recomputed."""
    head = int.from_bytes(raw[:10], "big")
    head = (head & ~(((1 << 50) - 1) << 5)) | (imei << 5)
    header = head.to_bytes(10, "big")
    data = raw[10:-2]
    return header + data + b"*" + bytes([_crc(header[1:] + data)])


def _write(buf: bytearray, start: int, bits: int, value: int) -> None:
    """Inverse of can_signals._read: whole bytes big-endian, single bits LSB-first."""
    if bits >= 8 and start % 8 == 0 and bits % 8 == 0:
        buf[start // 8 : start // 8 + bits // 8] = value.to_bytes(bits // 8, "big")
        return
    for i in range(bits):
        bit = start + i
        if (value >> i) & 1:
            buf[bit // 8] |= 1 << (bit % 8)


def frame(base_id: int, rack: int, values: dict) -> tuple[int, bytes]:
    spec = MESSAGES[base_id]
    buf = bytearray(8)
    for name, start, bits, scale, offset, _unit, _limits in spec["signals"]:
        if name not in values:
            continue
        v = values[name]
        raw = int(bool(v)) if bits == 1 else int(round((v - offset) / scale))
        _write(buf, start, bits, max(0, min(raw, (1 << bits) - 1)))
    return base_id | (rack << RACK_SHIFT), bytes(buf)


def can_packet(imei: int, frames: list[tuple[int, bytes]], ts: int) -> bytes:
    data = ts.to_bytes(4, "big") + bytes([22, len(frames)])  # 22 quarter-hours = UTC+5:30
    for can_id, payload in frames:
        data += can_id.to_bytes(4, "big") + bytes([len(payload)]) + payload
    return packet(imei, 6, data)


# --------------------------------------------------------------------------- simulated battery

class Rack:
    def __init__(self, index: int):
        self.i = index
        self.soc = 85.0 - 7 * index
        self.ah_out = 4500.0 + 300 * index
        self.ah_in = 4300.0 + 280 * index

    def step(self, t: float, dt: float) -> dict:
        # 10-minute cycle: discharge, rest, charge, rest.
        phase = (t % 600) / 600
        state = 2 if phase < 0.45 else 0 if phase < 0.5 else 1 if phase < 0.95 else 0
        current = {2: 60 + 15 * self.i, 1: -(45 + 10 * self.i), 0: 0.0}[state]
        current += 3 * math.sin(t / 17 + self.i)  # ripple
        if state == 2:
            self.soc = max(5.0, self.soc - 0.12 * dt / 5)
            self.ah_out += abs(current) * dt / 3600
        elif state == 1:
            self.soc = min(100.0, self.soc + 0.1 * dt / 5)
            self.ah_in += abs(current) * dt / 3600
        soc, soh = self.soc, 97 - 2 * self.i
        pack_v = 1300 + 1.6 * soc + 2 * self.i
        t_min = 26 + abs(current) * 0.04 + self.i
        t_max = t_min + 2.5 + 0.02 * abs(current)
        v_min = 3.10 + 0.0085 * soc - 0.01 * self.i
        faults = {name: False for name in FAULT_SIGNALS}
        # Rack 2 reports a charge over-temperature for part of every charge phase.
        if self.i == 1 and state == 1 and 0.6 < phase < 0.75:
            faults["charge_over_temp"] = True
        return {
            0x09200003: {"pack_voltage": pack_v, "rack_current": current, "soc": round(soc),
                         "soh": soh, "load_voltage": pack_v - 1.5},
            0x09200013: {**faults, "state": state, "cycle_count": 140 + 7 * self.i},
            0x08200033: {"min_cell_voltage": v_min, "max_cell_voltage": v_min + 0.035 + 0.01 * self.i,
                         "min_cell_voltage_index": (3 << 8) | 12, "max_cell_voltage_index": (7 << 8) | 4},
            0x08200043: {"min_cell_temp": t_min, "max_cell_temp": t_max,
                         "min_cell_temp_index": (2 << 8) | 1, "max_cell_temp_index": (9 << 8) | 3},
            0x08200053: {"min_cell_soc": soc / 100 - 0.015, "max_cell_soc": soc / 100 + 0.01,
                         "min_cell_soc_index": (3 << 8) | 12, "max_cell_soc_index": (5 << 8) | 8},
            0x08200063: {"min_cell_soh": soh / 100 - 0.01, "max_cell_soh": soh / 100,
                         "min_cell_soh_index": (4 << 8) | 2, "max_cell_soh_index": (1 << 8) | 6},
            0x08200083: {"ah_discharged": round(self.ah_out), "ah_charged": round(self.ah_in)},
        }


def _connect() -> socket.socket:
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def replay(path: str, delay: float) -> None:
    lines = [l.split("|", 1) for l in Path(path).read_text().splitlines() if "|" in l]
    with _connect() as s:
        for n, (_ptype, hexdata) in enumerate(lines, 1):
            s.sendall(bytes.fromhex(hexdata.strip()))
            time.sleep(delay)
        print(f"replayed {len(lines)} packets to {HOST}:{PORT}")
        time.sleep(1)


def simulate(imei: int, racks: int, interval: float, count: int, sample: str | None) -> None:
    sim = [Rack(i) for i in range(racks)]
    s = _connect()
    try:
        if sample:  # LTE module packets: the real dongle's device info and telemetry, re-addressed
            for ptype, hexdata in (l.split("|", 1) for l in Path(sample).read_text().splitlines() if "|" in l):
                if ptype in ("0", "1"):
                    s.sendall(with_imei(bytes.fromhex(hexdata.strip()), imei))
                    if ptype == "1":
                        break
        start, sent = time.time(), 0
        while count <= 0 or sent < count:
            t = time.time() - start
            frames = [frame(base, r.i, values) for r in sim for base, values in r.step(t, interval).items()]
            try:
                s.sendall(can_packet(imei, frames, int(time.time())))
            except OSError as e:  # e.g. the PC slept and the connection died: reconnect and go on
                print(f"{time.strftime('%H:%M:%S')} connection lost ({e}); reconnecting", flush=True)
                s.close()
                time.sleep(interval)
                s = _connect()
                continue
            sent += 1
            states = ", ".join(f"rack {r.i + 1} SOC {r.soc:.1f}%" for r in sim)
            print(f"{time.strftime('%H:%M:%S')} sent CAN message {sent} ({len(frames)} frames): {states}", flush=True)
            time.sleep(interval)
    finally:
        s.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    r = sub.add_parser("replay")
    r.add_argument("file")
    r.add_argument("--delay", type=float, default=0.05)
    m = sub.add_parser("simulate")
    m.add_argument("--imei", type=int, default=860710000000002)
    m.add_argument("--racks", type=int, default=2)
    m.add_argument("--interval", type=float, default=5.0)
    m.add_argument("--count", type=int, default=0, help="messages to send; 0 = until stopped")
    m.add_argument("--lte-sample", help="'type|hex' file to take one device-info and telemetry packet from")
    for sp in (r, m):
        sp.add_argument("--host", default=HOST, help="gateway address (default: this PC)")
        sp.add_argument("--allow-remote", action="store_true", help="required to send invented data anywhere but this PC")
    a = ap.parse_args()
    if a.host not in ("127.0.0.1", "localhost", "::1") and not a.allow_remote:
        ap.error(f"{a.host} is not this PC: this script invents data, add --allow-remote to send it there on purpose")
    globals()["HOST"] = a.host
    if a.mode == "replay":
        replay(a.file, a.delay)
    else:
        simulate(a.imei, a.racks, a.interval, a.count, a.lte_sample)


if __name__ == "__main__":
    main()
