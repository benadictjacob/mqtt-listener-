import unittest

from can_signals import battery_readings, decode_frame, system_readings

FIRST_TEST_FRAME = bytes.fromhex("04d2870862643034")  # client's 0x09200003 frame of 4 Dec 2026
TEST_PATTERN = bytes.fromhex("5b5c455667788978")      # fixed pattern the client's tool sent on every other ID


class CanSignalTest(unittest.TestCase):
    def test_rack_status_1_is_big_endian(self):
        f = decode_frame(0x09200003, FIRST_TEST_FRAME)
        self.assertTrue(f["valid"])
        self.assertEqual((f["rack"], f["signals"]["pack_voltage"], f["signals"]["rack_current"],
                          f["signals"]["soc"], f["signals"]["soh"]), (0, 123.4, 18.0, 98, 100))

    def test_rack_id_comes_from_bits_17_to_20(self):
        self.assertEqual(decode_frame(0x09220003, FIRST_TEST_FRAME)["rack"], 1)
        self.assertEqual(decode_frame(0x09220003, FIRST_TEST_FRAME)["message"], "Rack Status 1")

    def test_out_of_range_frames_are_invalid_and_not_used(self):
        for can_id in (0x09200003, 0x09200013, 0x08200033, 0x08200043, 0x08200053, 0x08200063, 0x08200083):
            self.assertFalse(decode_frame(can_id, TEST_PATTERN)["valid"], hex(can_id))
        readings = battery_readings({"Rack Status 1": decode_frame(0x09200003, TEST_PATTERN)})
        self.assertNotIn("voltage", readings)

    def test_unknown_id_is_ignored(self):
        self.assertIsNone(decode_frame(0x18FF50E5, TEST_PATTERN))

    def test_faults_and_state(self):
        faults = decode_frame(0x09200013, bytes.fromhex("0300000200000000"))
        r = battery_readings({"Rack Faults 1": faults})
        self.assertEqual((r["status"], r["faults"]), ("Fault", ["over_voltage", "under_voltage"]))
        idle = battery_readings({"Rack Faults 1": decode_frame(0x09200013, bytes(8))})
        self.assertEqual((idle["status"], idle["faults"]), ("Idle", []))


def rack_state(*frames, time="2026-12-09 09:25:12"):
    """rack id -> message -> stored frame, as ingest.py keeps them in raw_data.can."""
    racks = {}
    for can_id, data in frames:
        f = decode_frame(can_id, bytes.fromhex(data))
        racks.setdefault(str(f["rack"]), {})[f["message"]] = {**f, "time_utc": time}
    return racks


class SystemReadingsTest(unittest.TestCase):
    # Rack 0: 123.4 V, +18 A, SOC 98, SOH 100. Rack 1: 124.0 V, +10 A, SOC 90, SOH 96.
    R0 = (0x09200003, "04d2870862643034")
    R1 = (0x09220003, "04d883e85a6004d8")

    def test_racks_combine_by_physics(self):
        r = system_readings(rack_state(self.R0, self.R1))
        self.assertEqual(r["racks_reporting"], ["0", "1"])
        self.assertEqual((r["voltage"], r["current"], r["soc"], r["soh"]), (123.7, 28.0, 94.0, 98.0))
        self.assertEqual(r["power"], round(123.4 * 18 + 124.0 * 10, 1))

    def test_hottest_rack_is_the_temperature(self):
        r = system_readings(rack_state((0x08200043, "00f5013801020408"), (0x08220043, "00f0017201020408")))
        self.assertEqual(r["temperature"], 37.0)

    def test_a_fault_on_any_rack_is_a_device_fault(self):
        r = system_readings(rack_state((0x09200013, "0000000100780000"), (0x09220013, "0200000200800000")))
        self.assertEqual(r["status"], "Fault")
        self.assertEqual(r["rack_faults"], {"1": ["under_voltage"]})
        self.assertEqual(r["faults"], ["under_voltage"])
        self.assertEqual(r["cycle_count"], 128)
        self.assertIsNone(r["state"])  # rack 0 charging, rack 1 discharging

    def test_state_when_racks_agree(self):
        r = system_readings(rack_state((0x09200013, "0000000100780000"), (0x09220013, "0000000000780000")))
        self.assertEqual((r["state"], r["status"], r["rack_faults"]), (1, "Charging", {}))

    def test_stale_and_invalid_racks_are_left_out(self):
        racks = rack_state(self.R0)
        racks.update(rack_state(self.R1, time="2026-12-09 08:00:00"))       # 85 min older
        racks.update(rack_state((0x09240003, TEST_PATTERN.hex())))           # rack 2: test pattern
        r = system_readings(racks)
        self.assertEqual((r["racks_reporting"], r["voltage"], r["current"]), (["0"], 123.4, 18.0))

    def test_no_usable_frames_means_no_readings(self):
        self.assertEqual(system_readings(rack_state((0x09200003, TEST_PATTERN.hex()))), {})


if __name__ == "__main__":
    unittest.main()
