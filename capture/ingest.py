"""Store decoded vendor packets against the device whose IMEI they carry.

Shared by tcp_gateway.py (raw TCP) and listener.py (packets published over
MQTT), so both transports end up in the same tables:

  raw_packets          every packet, registered IMEI or not (deduplicated by bytes)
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

from vendor_packet import Packet, decode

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
        arrived = datetime.now(timezone.utc)
        imei = str(packet.imei)
        if packet.crc_ok:
            decode(packet)
        row = conn.execute("select id from devices where imei=%s", (imei,)).fetchone()
        device_id = row[0] if row else None
        with conn.transaction():
            inserted = conn.execute(
                """insert into raw_packets(received_at,transport,source,imei,packet_type,crc_ok,device_id,raw,raw_sha256,decoded)
                   values(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) on conflict(raw_sha256) do nothing returning id""",
                (arrived, transport, source, imei, packet.type, packet.crc_ok, device_id, packet.raw,
                 hashlib.sha256(packet.raw).hexdigest(), json.dumps(packet.records) if packet.crc_ok else None),
            ).fetchone()
            if not inserted:
                return "duplicate"
            if not packet.crc_ok:
                return "bad_crc"
            if not device_id:
                return "unknown_imei"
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
            conn.execute(
                "insert into telemetry_history(device_id,received_at,payload) values(%s,%s,%s)",
                (device_id, arrived, json.dumps({"source": transport, "packet": kind, "can": packet.records})),
            )
            state = {"can_frames": packet.records}
        else:
            state = None
        # Merge into raw_data so LTE status never overwrites BMS readings (and vice versa).
        if state is not None:
            conn.execute(
                """insert into device_current_data(device_id,received_at,raw_data) values(%s,%s,%s)
                   on conflict(device_id) do update set received_at=excluded.received_at,
                     raw_data=device_current_data.raw_data || excluded.raw_data""",
                (device_id, arrived, json.dumps(state)),
            )
        conn.execute(
            "update devices set last_seen_at=%s where id=%s and (last_seen_at is null or last_seen_at<%s)",
            (arrived, device_id, arrived),
        )
