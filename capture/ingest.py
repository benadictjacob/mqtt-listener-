"""Store decoded vendor packets against the device whose IMEI they carry.

Shared by tcp_gateway.py (raw TCP) and listener.py (packets published over
MQTT), so both transports end up in the same tables:

  raw_packets          every valid packet of a registered device (deduplicated by bytes)

Packets with a bad checksum or an IMEI no device is registered under are not
stored anywhere.
  telemetry_history    one row per decoded record of a registered device
  device_current_data  latest LTE status merged into raw_data; BMS columns untouched
  devices.last_seen_at
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone

import psycopg

from can_signals import decode_frame, system_readings
from vendor_packet import Packet, decode

# device_current_data columns filled from decoded CAN (and by the JSON simulator).
BATTERY_FIELDS = ("voltage", "current", "power", "soc", "soh", "temperature")

# Device clocks read 2026-07-27 before the module gets network time; such a
# timestamp is replaced by the arrival time rather than filed months back.
CLOCK_PAST = timedelta(days=2)
CLOCK_FUTURE = timedelta(minutes=10)


def record_time(record: dict, arrived: datetime) -> datetime:
    device = datetime.strptime(record["time_utc"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return device if arrived - CLOCK_PAST <= device <= arrived + CLOCK_FUTURE else arrived


class Store:
    """One Postgres connection, serialised by a lock; reconnects after a failure."""

    def __init__(self, url: str):
        self.url = url
        self.lock = threading.Lock()
        self.conn: psycopg.Connection | None = None

    def _connection(self) -> psycopg.Connection:
        if self.conn is None or self.conn.closed:
            self.conn = psycopg.connect(self.url, autocommit=True)
        return self.conn

    def save(self, packet: Packet, transport: str, source: str) -> str:
        """Returns 'stored', 'duplicate', 'unknown_imei' or 'bad_crc'."""
        with self.lock:
            try:
                return self._save(self._connection(), packet, transport, source)
            except psycopg.OperationalError:
                self.conn = None
                raise

    def _save(self, conn: psycopg.Connection, packet: Packet, transport: str, source: str) -> str:
        # Only packets from registered devices are kept; anything else is dropped
        # here and appears only in the gateway's log line.
        if not packet.crc_ok:
            return "bad_crc"
        row = conn.execute("select id from devices where imei=%s", (str(packet.imei),)).fetchone()
        if not row:
            return "unknown_imei"
        device_id = row[0]
        arrived = datetime.now(timezone.utc)
        decode(packet)
        with conn.transaction():
            inserted = conn.execute(
                """insert into raw_packets(received_at,transport,source,imei,packet_type,crc_ok,device_id,raw,raw_sha256,decoded)
                   values(%s,%s,%s,%s,%s,true,%s,%s,%s,%s) on conflict(raw_sha256) do nothing returning id""",
                (arrived, transport, source, str(packet.imei), packet.type, device_id, packet.raw,
                 hashlib.sha256(packet.raw).hexdigest(), json.dumps(packet.records)),
            ).fetchone()
            if not inserted:
                return "duplicate"
            self._apply(conn, device_id, packet, transport, arrived)
        return "stored"

    def _apply(self, conn: psycopg.Connection, device_id: str, packet: Packet, transport: str, arrived: datetime) -> None:
        kind = packet.type_name
        if kind == "telemetry":
            latest = None
            for record in packet.records:
                at = record_time(record, arrived)
                conn.execute(
                    "insert into telemetry_history(device_id,received_at,payload) values(%s,%s,%s)",
                    (device_id, at, json.dumps({"source": transport, "packet": kind, "lte": record})),
                )
                if record["live"] and (latest is None or at >= latest[0]):
                    latest = (at, record)
            state = {"lte": latest[1]} if latest else None
        elif kind == "device_info":
            state = {"device_info": packet.records[0]}
        elif kind == "can":
            self._apply_can(conn, device_id, packet, transport, arrived)
            state = None
        else:
            state = None
        # Merge into raw_data so LTE status never overwrites BMS readings (and vice versa).
        if state is not None:
            conn.execute(
                """insert into device_current_data(device_id,received_at,raw_data) values(%s,%s,%s)
                   on conflict(device_id) do update set
                     received_at=greatest(device_current_data.received_at, excluded.received_at),
                     raw_data=device_current_data.raw_data || excluded.raw_data""",
                (device_id, arrived, json.dumps(state)),
            )
        conn.execute(
            "update devices set last_seen_at=%s where id=%s and (last_seen_at is null or last_seen_at<%s)",
            (arrived, device_id, arrived),
        )

    def _apply_can(self, conn: psycopg.Connection, device_id: str, packet: Packet, transport: str, arrived: datetime) -> None:
        """Decode each frame's signals, keep the latest frame per rack and message, and
        fill the battery fields and history from the frames that passed the range checks."""
        at = record_time(packet.records[0], arrived) if packet.records else arrived
        frames = []
        for frame in packet.records:
            decoded = decode_frame(int(frame["can_id"], 16), bytes.fromhex(frame["data"]))
            frames.append({**frame, **(decoded or {"message": None, "rack": None, "valid": False, "signals": {}})})

        row = conn.execute(
            "select raw_data->'can', received_at from device_current_data where device_id=%s for update", (device_id,),
        ).fetchone()
        latest = (row[0] if row and row[0] else {}) or {}
        for f in frames:
            if f["message"] is None:
                continue
            racks = latest.setdefault(str(f["rack"]), {})
            previous = racks.get(f["message"])
            if previous is None or previous["time_utc"] <= f["time_utc"]:  # never let an older frame win
                racks[f["message"]] = {k: f[k] for k in ("can_id", "dlc", "data", "time_utc", "valid", "signals", "invalid")}

        # Device-level figures combine every rack that is currently reporting.
        readings = system_readings(latest)
        fresh_valid = any(f["valid"] for f in frames)

        conn.execute(
            "insert into telemetry_history(device_id,received_at,payload) values(%s,%s,%s)",
            (device_id, at, json.dumps({
                "source": transport, "packet": "can", "can": frames,
                # Only when this message carried a usable frame, so test patterns add no chart points.
                **({"telemetry": {k: readings[k] for k in BATTERY_FIELDS if k in readings}}
                   if fresh_valid and any(k in readings for k in BATTERY_FIELDS) else {}),
            })),
        )
        # bms_faults: every active fault name across racks; bms_rack_faults: rack -> names.
        # Both are null when no rack sent a usable Rack Faults 1 frame (health unknown).
        state = {"can": latest, "can_received_at": at.isoformat(), "can_frames": packet.records,
                 "bms_faults": readings.get("faults"), "bms_rack_faults": readings.get("rack_faults"),
                 "bms_state": readings.get("state"), "bms_cycle_count": readings.get("cycle_count"),
                 "racks_reporting": readings.get("racks_reporting")}
        columns = {k: readings[k] for k in (*BATTERY_FIELDS, "status") if k in readings}
        names = ",".join(columns)
        conn.execute(
            f"""insert into device_current_data(device_id,received_at,raw_data{',' + names if names else ''})
                values(%s,%s,%s{',%s' * len(columns)})
                on conflict(device_id) do update set
                  received_at=greatest(device_current_data.received_at, excluded.received_at),
                  raw_data=device_current_data.raw_data || excluded.raw_data
                  {''.join(f',{c}=excluded.{c}' for c in columns)}""",
            (device_id, arrived, json.dumps(state), *columns.values()),
        )
