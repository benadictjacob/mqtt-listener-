"""Re-decode a device's stored CAN packets with the current can_signals.py.

Usage: python redecode_can.py <imei>

Replays the device's type-6 rows from raw_packets in arrival order: its CAN
history rows and latest CAN state are rebuilt, and battery fields filled from
the valid frames. Telemetry, device info and the raw packets are untouched.
"""

import os
import sys

import psycopg

from ingest import Store
from vendor_packet import decode, split_stream


def main(imei: str) -> None:
    store = Store(os.environ["DATABASE_URL"])
    conn = store._connection()
    row = conn.execute("select id from devices where imei=%s", (imei,)).fetchone()
    if not row:
        sys.exit(f"no device with IMEI {imei}")
    device_id = row[0]
    packets = conn.execute(
        "select raw, received_at from raw_packets where device_id=%s and packet_type=6 order by received_at",
        (device_id,),
    ).fetchall()
    with conn.transaction():
        removed = conn.execute(
            "delete from telemetry_history where device_id=%s and payload->>'packet'='can'", (device_id,),
        ).rowcount
        conn.execute(
            """update device_current_data set raw_data = raw_data - 'can' - 'can_frames' - 'can_received_at' - 'bms_faults'
                 - 'bms_rack_faults' - 'bms_state' - 'bms_cycle_count' - 'racks_reporting',
                 voltage=null, current=null, power=null, soc=null, soh=null, temperature=null, status=null
               where device_id=%s""",
            (device_id,),
        )
        for raw, received_at in packets:
            [packet], _ = split_stream(bytes(raw))
            store._apply_can(conn, device_id, decode(packet), "tcp", received_at)
    print(f"{imei}: removed {removed} old CAN history rows, re-decoded {len(packets)} CAN packets")
    print(conn.execute(
        "select voltage, current, soc, soh, temperature, status, raw_data->'bms_faults' from device_current_data where device_id=%s",
        (device_id,),
    ).fetchone())


if __name__ == "__main__":
    main(sys.argv[1])
