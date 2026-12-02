"""Public port 1883: raw "$...*" TCP packets and MQTT on the same port.

The LTE module can speak either protocol. A connection that opens with an MQTT
CONNECT (first byte 0x10) is relayed byte-for-byte to the Mosquitto broker,
which keeps doing MQTT authentication and delivery. Every other connection is
treated as the vendor's raw stream: decoded here and stored by IMEI.

Everything a raw connection sends is logged as it arrives (hex, before any
parsing), together with each packet cut from it and any bytes that could not
be parsed, to stdout and to a rotating file that survives container rebuilds.
Nothing received is dropped silently.

The vendor spec defines no acknowledgement, so raw packets get none; the
module's resends are dropped as duplicates in ingest.py.
"""

from __future__ import annotations

import asyncio
import json
import logging
import logging.handlers
import os
import signal
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from ingest import Store
from vendor_packet import HEADER_LEN, bits, split_stream

LISTEN_PORT = int(os.environ.get("GATEWAY_PORT", "1883"))
BROKER_HOST = os.environ.get("MQTT_BROKER_HOST", "broker")
BROKER_PORT = int(os.environ.get("MQTT_BROKER_PORT", "1883"))
DATABASE_URL = os.environ["DATABASE_URL"]
LOG_FILE = Path(os.environ.get("GATEWAY_LOG_FILE", "/app/captures/gateway.jsonl"))

MQTT_CONNECT = 0x10  # first byte of every MQTT session
# MQTT pass-through to Mosquitto. Off: every connection is treated and logged as raw
# data, so nothing a device sends can end up in the broker unseen. Set to "on" to
# let MQTT clients through again; the relay code below is unchanged.
MQTT_RELAY = os.environ.get("GATEWAY_MQTT_RELAY", "off").lower() in ("on", "true", "1", "yes")
FIRST_BYTE_TIMEOUT = 30  # seconds a new connection may stay silent
# Seconds between raw packets before we hang up. Generous so a module that keeps
# one connection open between reports is never cut off; TCP keepalive below
# closes connections that died silently.
RAW_IDLE_TIMEOUT = int(os.environ.get("RAW_IDLE_TIMEOUT", "1800"))
MAX_PACKET = HEADER_LEN + 4095 + 2  # the 12-bit length field caps a packet here
MAX_BUFFER = 1024 * 1024  # unparsed bytes held per connection before giving up on it
READ_SIZE = 65536
MAX_CONNECTIONS = 5000

log = logging.getLogger("tcp_gateway")
log.setLevel(logging.INFO)
log.addHandler(logging.StreamHandler(sys.stdout))
try:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    log.addHandler(logging.handlers.RotatingFileHandler(LOG_FILE, maxBytes=50 * 1024 * 1024, backupCount=20))
except OSError as error:  # still log to stdout if the volume is missing
    print(json.dumps({"event": "log_file_unavailable", "error": str(error)}), flush=True)
for handler in log.handlers:
    handler.setFormatter(logging.Formatter("%(message)s"))

store = Store(DATABASE_URL)
slots = asyncio.Semaphore(MAX_CONNECTIONS)


def event(name: str, **fields: object) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    log.info(json.dumps({"at": now, "event": name, **fields}, separators=(",", ":")))


def enable_keepalive(writer: asyncio.StreamWriter) -> None:
    """Probe an idle device connection so one that died silently (lost coverage,
    new mobile session) is closed within ~10 minutes instead of holding a slot."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, value in (("TCP_KEEPIDLE", 300), ("TCP_KEEPINTVL", 60), ("TCP_KEEPCNT", 5)):
        if hasattr(socket, name):
            sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)


def skip_to_next_start(buffer: bytes) -> bytes:
    nxt = buffer.find(b"$", 1)
    return buffer[nxt:] if nxt != -1 else b""


def resync(buffer: bytes) -> bytes:
    """Drop bytes up to the next '$' when the buffer cannot start a valid packet.

    Any packet type is accepted (unknown ones are stored undecoded); a candidate
    is rejected only when its length field does not land on the '*' end marker.
    """
    if buffer[:1] != b"$":
        return skip_to_next_start(buffer)
    if len(buffer) < HEADER_LEN:
        return buffer  # header still arriving
    end = HEADER_LEN + bits(buffer[:HEADER_LEN], 8, 12) + 2
    if len(buffer) < end or buffer[end - 2] == 0x2A:
        return buffer  # body still arriving, or well-formed (split_stream takes it)
    return skip_to_next_start(buffer)


async def save(packet, peer: str) -> str:
    try:
        return await asyncio.to_thread(store.save, packet, "tcp", peer)
    except Exception as error:  # keep the connection; the packet is still logged with its bytes
        return f"store_error: {error}"


async def raw_session(first: bytes, reader: asyncio.StreamReader, peer: str) -> None:
    buffer, chunk, packets_seen, bytes_seen, closed = b"", first, 0, 0, False
    while True:
        if chunk:
            bytes_seen += len(chunk)
            event("tcp_bytes", source=peer, count=len(chunk), hex=chunk.hex())
            buffer += chunk
        # Take every complete packet, resyncing past garbage, before reading more.
        while True:
            packets, rest = split_stream(buffer)
            for packet in packets:
                packets_seen += 1
                status = await save(packet, peer)
                event("tcp_packet", source=peer, imei=str(packet.imei), type=packet.type,
                      type_name=packet.type_name, bytes=len(packet.raw), crc_ok=packet.crc_ok,
                      status=status, hex=packet.raw.hex())
            # At end of stream nothing more will arrive, so a waiting partial packet is garbage too.
            buffer = skip_to_next_start(rest) if closed and rest else resync(rest)
            if len(buffer) < len(rest):
                dropped = rest[: len(rest) - len(buffer)]
                event("tcp_unparsed_bytes", source=peer, count=len(dropped), hex=dropped.hex())
            if not buffer or len(buffer) == len(rest):
                break
        if closed:
            event("tcp_closed", source=peer, bytes=bytes_seen, packets=packets_seen)
            return
        if len(buffer) > MAX_BUFFER:
            event("tcp_buffer_overflow", source=peer, count=len(buffer), hex=buffer.hex())
            return
        try:
            chunk = await asyncio.wait_for(reader.read(READ_SIZE), RAW_IDLE_TIMEOUT)
        except asyncio.TimeoutError:
            event("tcp_idle_timeout", source=peer, seconds=RAW_IDLE_TIMEOUT, bytes=bytes_seen, packets=packets_seen,
                  pending_hex=buffer.hex())
            return
        except (ConnectionError, OSError) as error:
            event("tcp_connection_lost", source=peer, error=str(error), bytes=bytes_seen, packets=packets_seen,
                  pending_hex=buffer.hex())
            return
        closed = not chunk


async def relay_to_broker(first: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    b_reader, b_writer = await asyncio.open_connection(BROKER_HOST, BROKER_PORT)
    b_writer.write(first)

    async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while chunk := await src.read(65536):
                dst.write(chunk)
                await dst.drain()
        except (ConnectionError, OSError):
            pass  # either side hung up abruptly; closing the other side is all there is to do
        finally:
            dst.close()

    tasks = [asyncio.create_task(pipe(reader, b_writer)), asyncio.create_task(pipe(b_reader, writer))]
    _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = "%s:%s" % writer.get_extra_info("peername")[:2]
    if slots.locked():
        event("connection_refused_full", source=peer)
        writer.close()
        return
    async with slots:
        try:
            first = await asyncio.wait_for(reader.read(1), FIRST_BYTE_TIMEOUT)
            if not first:
                event("tcp_empty_connection", source=peer)
            elif first[0] == MQTT_CONNECT and MQTT_RELAY:
                # MQTT: the broker logs the session; payloads are not logged here (they carry passwords).
                event("mqtt_connection", source=peer)
                await relay_to_broker(first, reader, writer)
            else:
                event("tcp_connected", source=peer, first_byte=first.hex())
                enable_keepalive(writer)
                await raw_session(first, reader, peer)
        except asyncio.TimeoutError:
            event("tcp_silent_connection", source=peer, seconds=FIRST_BYTE_TIMEOUT)
        except (ConnectionError, OSError) as error:
            event("tcp_connection_lost", source=peer, error=str(error))
        finally:
            writer.close()


async def main() -> None:
    server = await asyncio.start_server(handle, "0.0.0.0", LISTEN_PORT)
    event("gateway_listening", port=LISTEN_PORT, mqtt_relay=MQTT_RELAY,
          broker=f"{BROKER_HOST}:{BROKER_PORT}", log_file=str(LOG_FILE))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(main())
