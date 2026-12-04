"""Battery values inside the BMS CAN frames, from IOT_CAN_Msg.xlsx.

A CAN ID is built from the sheet's columns: priority (bits 26-28), message
group (21-25), rack ID (17-20), message index (4-7) and source node (0-3).
The sheet lists every message for rack 0; the same message for rack N has N
in bits 17-20 (the 4 Dec capture had racks 0 and 1, e.g. 0x09200003 and
0x09220003).

Byte order: multi-byte signals are big-endian (Motorola). The client's first
real test frame, 0x09200003 = 04 D2 87 08 62 64 30 34, reads 123.4 V, 18.00 A,
SOC 98 %, SOH 100 % that way and nonsense (5376.4 V, -305.85 A) little-endian.
Single-bit and short signals (faults, state) are read with bit 0 as the least
significant bit of byte 0; the client has not confirmed this numbering yet.

Every value has a plausible range. A frame with any value outside it is kept
and shown, but marked invalid and not used for the battery readings, so test
patterns (the 5B 5C 45 56 ... frames of 4 Dec) cannot raise false alarms.
"""

from __future__ import annotations

RACK_SHIFT, RACK_MASK = 17, 0xF

# signal: (name, start bit, bits, scale, offset, unit, (min, max) or None)
MESSAGES: dict[int, dict] = {
    0x09200003: {"name": "Rack Status 1", "signals": [
        ("pack_voltage", 0, 16, 0.1, 0, "V", (0, 1500)),
        ("rack_current", 16, 16, 0.01, -327.68, "A", None),
        ("soc", 32, 8, 1, 0, "%", (0, 100)),
        ("soh", 40, 8, 1, 0, "%", (0, 100)),
        ("load_voltage", 48, 16, 0.1, 0, "V", (0, 1500)),
    ]},
    0x09200013: {"name": "Rack Faults 1", "signals": [
        *[(name, bit, 1, 1, 0, "flag", None) for bit, name in enumerate([
            "over_voltage", "under_voltage", "charge_over_temp", "discharge_over_temp",
            "charge_under_temp", "discharge_under_temp", "discharge_over_current_slow",
            "discharge_over_current_fast", "charge_over_current_slow", "charge_over_current_fast",
            "positive_contactor_weld", "negative_contactor_weld", "fuse", "manual_rotary_switch",
            "precharge", "insulation_negative", "insulation_positive", "bmu_comm_fault",
            "bmu_comm_warning", "csm_comm_fault", "csm_comm_warning",
        ])],
        ("state", 24, 3, 1, 0, "enum", (0, 2)),  # 0 idle, 1 charge, 2 discharge
        ("cycle_count", 32, 16, 1, 0, "", None),
    ]},
    0x08200083: {"name": "Rack Status 9", "signals": [
        # Lifetime totals; 10 million Ah is far beyond any rack's life, so larger means bad data.
        ("ah_discharged", 0, 32, 1, 0, "Ah", (0, 10_000_000)),
        ("ah_charged", 32, 32, 1, 0, "Ah", (0, 10_000_000)),  # the sheet says 64 bits, which cannot fit; 32 assumed
    ]},
    0x08200033: {"name": "Rack Status 4", "signals": [
        ("min_cell_voltage", 0, 16, 0.001, 0, "V", (0, 5)),
        ("max_cell_voltage", 16, 16, 0.001, 0, "V", (0, 5)),
        ("min_cell_voltage_index", 32, 16, 1, 0, "", None),
        ("max_cell_voltage_index", 48, 16, 1, 0, "", None),
    ]},
    0x08200043: {"name": "Rack Status 5", "signals": [
        ("min_cell_temp", 0, 16, 0.1, 0, "°C", (-40, 125)),
        ("max_cell_temp", 16, 16, 0.1, 0, "°C", (-40, 125)),
        ("min_cell_temp_index", 32, 16, 1, 0, "", None),
        ("max_cell_temp_index", 48, 16, 1, 0, "", None),
    ]},
    0x08200053: {"name": "Rack Status 6", "signals": [
        ("min_cell_soc", 0, 16, 0.001, 0, "", (0, 100)),
        ("max_cell_soc", 16, 16, 0.001, 0, "", (0, 100)),
        ("min_cell_soc_index", 32, 16, 1, 0, "", None),
        ("max_cell_soc_index", 48, 16, 1, 0, "", None),
    ]},
    0x08200063: {"name": "Rack Status 7", "signals": [
        ("min_cell_soh", 0, 16, 0.001, 0, "", (0, 100)),
        ("max_cell_soh", 16, 16, 0.001, 0, "", (0, 100)),
        ("min_cell_soh_index", 32, 16, 1, 0, "", None),
        ("max_cell_soh_index", 48, 16, 1, 0, "", None),
    ]},
}

FAULT_SIGNALS = [s[0] for s in MESSAGES[0x09200013]["signals"] if s[5] == "flag"]
STATES = {0: "Idle", 1: "Charging", 2: "Discharging"}


def _read(data: bytes, start: int, bits: int) -> int | None:
    if bits >= 8 and start % 8 == 0 and bits % 8 == 0:  # whole bytes, big-endian
        a, b = start // 8, start // 8 + bits // 8
        return int.from_bytes(data[a:b], "big") if b <= len(data) else None
    if (start + bits + 7) // 8 > len(data):
        return None
    value = 0
    for i in range(bits):  # bit 0 = least significant bit of byte 0
        bit = start + i
        value |= ((data[bit // 8] >> (bit % 8)) & 1) << i
    return value


def decode_frame(can_id: int, data: bytes) -> dict | None:
    """Return {"message", "rack", "valid", "signals", "invalid"} or None for an unknown ID."""
    rack = (can_id >> RACK_SHIFT) & RACK_MASK
    spec = MESSAGES.get(can_id & ~(RACK_MASK << RACK_SHIFT))
    if spec is None:
        return None
    signals, invalid = {}, []
    for name, start, bits, scale, offset, _unit, limits in spec["signals"]:
        raw = _read(data, start, bits)
        if raw is None:
            invalid.append(name)
            continue
        value = round(raw * scale + offset, 4)
        if bits == 1:
            value = bool(raw)
        signals[name] = value
        if limits and not (limits[0] <= value <= limits[1]):
            invalid.append(name)
    # A rack minimum above its maximum (e.g. min cell voltage > max) cannot be real data.
    for name in list(signals):
        if name.startswith("min_") and not name.endswith("_index"):
            peer = "max_" + name[4:]
            if peer in signals and signals[name] > signals[peer]:
                invalid += [name, peer]
    return {"message": spec["name"], "rack": rack, "valid": not invalid, "signals": signals, "invalid": invalid}


def battery_readings(frames_by_message: dict[str, dict]) -> dict:
    """Pack-level readings for the device's battery fields from one rack's latest valid frames."""
    out: dict = {}
    status1 = frames_by_message.get("Rack Status 1")
    if status1 and status1["valid"]:
        s = status1["signals"]
        out.update(voltage=s["pack_voltage"], current=s["rack_current"], soc=s["soc"], soh=s["soh"],
                   power=round(s["pack_voltage"] * s["rack_current"], 1))
    status5 = frames_by_message.get("Rack Status 5")
    if status5 and status5["valid"]:
        out["temperature"] = status5["signals"]["max_cell_temp"]
    faults = frames_by_message.get("Rack Faults 1")
    if faults and faults["valid"]:
        active = [f for f in FAULT_SIGNALS if faults["signals"].get(f)]
        out["status"] = "Fault" if active else STATES.get(faults["signals"]["state"], "Normal")
        out["faults"] = active
    return out
