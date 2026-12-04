import unittest

from can_signals import battery_readings, decode_frame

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


if __name__ == "__main__":
    unittest.main()
