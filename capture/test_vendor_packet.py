"""Decoder tests against packets captured from the client's module (IMEI 860710082028344).

Run: python -m unittest test_vendor_packet   (from the capture/ directory)
"""

import unittest
from datetime import datetime, timezone

from vendor_packet import decode, split_stream

DEVICE_INFO = bytes.fromhex(
    "2406e0e1d9f5d63467006afd695c1638393931393530393132393636393531383037365452414e5453443447"
    "32332e20312e20202032323631363654532d443432332e20312e20202032323631363654532d445231332e20"
    "302e202020363236313332585858585858000000005043422d303236312d41432a21"
)
TELEMETRY = bytes.fromhex(
    "2403b0e1d9f5d6346701805204deca0bf58cc1ac204e8a20091909b60000011c86c000000080dd0000000000"
    "000000000000000000000000000000000000006afd69ba16002a18"
)


def can_packet(imei: int, frames: list[tuple[int, bytes]], ts: int = 1795000000) -> bytes:
    data = ts.to_bytes(4, "big") + bytes([22, len(frames)])
    for can_id, payload in frames:
        data += can_id.to_bytes(4, "big") + bytes([len(payload)]) + payload
    header = ((36 << 72) | (len(data) << 60) | (1 << 55) | (imei << 5) | 6).to_bytes(10, "big")
    crc = 0
    for b in header[1:] + data:
        crc ^= b
    return header + data + b"*" + bytes([crc])


class HeaderTest(unittest.TestCase):
    def test_real_packets_carry_the_module_imei_and_type(self):
        packets, rest = split_stream(DEVICE_INFO + TELEMETRY)
        self.assertEqual(rest, b"")
        self.assertEqual([(p.imei, p.type_name, p.crc_ok) for p in packets],
                         [(860710082028344, "device_info", True), (860710082028344, "telemetry", True)])

    def test_corrupted_byte_fails_crc(self):
        broken = bytearray(TELEMETRY)
        broken[20] ^= 0x01
        [packet], _ = split_stream(bytes(broken))
        self.assertFalse(packet.crc_ok)

    def test_incomplete_packet_is_left_for_the_next_read(self):
        packets, rest = split_stream(TELEMETRY[:-5])
        self.assertEqual(packets, [])
        self.assertEqual(rest, TELEMETRY[:-5])


class DeviceInfoTest(unittest.TestCase):
    def test_fields(self):
        [packet], _ = split_stream(DEVICE_INFO)
        [info] = decode(packet).records
        self.assertEqual(info["iccid"], "89919509129669518076")
        self.assertEqual(info["vid"], "TRAN")
        self.assertEqual(info["cell_fw_name"], "TSD4G")
        self.assertEqual(info["hw_info"], "PCB-0261-AC")
        self.assertEqual(info["tz_quarter_hours"], 22)


class TelemetryTest(unittest.TestCase):
    def test_fields(self):
        [packet], _ = split_stream(TELEMETRY)
        [record] = decode(packet).records
        self.assertEqual(record["time_utc"], "2026-11-18 09:02:50")
        self.assertEqual((record["frame"], record["live"]), (164, 1))
        self.assertEqual((record["operator"], record["signal"], record["mcc"], record["mnc"]), ("Airtel", 15, 404, 95))
        self.assertEqual((record["lat"], record["lon"]), (10.294336, 76.317915))
        self.assertEqual((record["power"], record["supply_v"], record["internal_batt_v"]), (1, 11.0, 3.2))


class CanTest(unittest.TestCase):
    def test_frames(self):
        raw = can_packet(860710082028344, [(0x09200003, bytes.fromhex("0002008057620002")), (0x09200013, b"\x00\x00\x00\x01")])
        [packet], _ = split_stream(raw)
        frames = decode(packet).records
        self.assertTrue(packet.crc_ok)
        self.assertEqual([(f["can_id"], f["dlc"], f["data"]) for f in frames],
                         [("0x09200003", 8, "0002008057620002"), ("0x09200013", 4, "00000001")])


class ClockTest(unittest.TestCase):
    def test_unset_device_clock_falls_back_to_arrival(self):
        from ingest import record_time

        arrived = datetime(2026, 11, 18, 15, 0, tzinfo=timezone.utc)
        self.assertEqual(record_time({"time_utc": "2026-07-27 14:20:08"}, arrived), arrived)
        self.assertEqual(record_time({"time_utc": "2026-11-18 14:59:50"}, arrived),
                         datetime(2026, 11, 18, 14, 59, 50, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
