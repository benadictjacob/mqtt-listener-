"""Public port 1883: raw "$...*" TCP packets and MQTT on the same port.

The LTE module can speak either protocol. The first byte of each connection
decides: '$' is the vendor's raw packet stream, decoded here and stored by
IMEI; anything else is relayed byte-for-byte to the Mosquitto broker, which
keeps doing MQTT authentication and delivery.

The vendor spec defines no acknowledgement, so raw packets get none; the
module's resends are dropped as duplicates in ingest.py.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import socket
import sys

from ingest import Store
from vendor_packet import HEADER_LEN, PACKET_TYPES, bits, split_stream

LISTEN_PORT = int(os.environ.get("GATEWAY_PORT", "1883"))
BROKER_HOST = os.environ.get("MQTT_BROKER_HOST", "broker")
BROKER_PORT = int(os.environ.get("MQTT_BROKER_PORT", "1883"))
DATABASE_URL = os.environ["DATABASE_URL"]

FIRST_BYTE_TIMEOUT = 30  # seconds a new connection may stay silent
# Seconds between raw packets before we hang up. The module keeps one connection
# open and reports every several minutes (~12-13 on 18 Nov); a 5-minute limit cut
# it off between reports and made it reconnect, so allow well over one interval.
RAW_IDLE_TIMEOUT = int(os.environ.get("RAW_IDLE_TIMEOUT", "1800"))
MAX_BUFFER = 64 * 1024  # a packet is at most 10 + 4095 + 2 bytes
MAX_CONNECTIONS = 5000

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
log = logging.getLogger("tcp_gateway")
store = Store(DATABASE_URL)
slots = asyncio.Semaphore(MAX_CONNECTIONS)


def event(name: str, **fields: object) -> None:
    log.info(json.dumps({"event": name, **fields}, separators=(",", ":")))


def plausible_header(head: bytes) -> bool:
    """A real header names a known packet type and at most 32 packets."""
    return bits(head, 75, 5) in PACKET_TYPES and bits(head, 20, 5) <= 32


def skip_to_next_start(buffer: bytes) -> bytes:
    nxt = buffer.find(b"$", 1)
    return buffer[nxt:] if nxt != -1 else b""


def resync(buffer: bytes) -> bytes:
    """Drop bytes up to the next '$' when the buffer cannot start a valid packet."""
    if buffer[:1] != b"$":
        return skip_to_next_start(buffer)
    if len(buffer) < HEADER_LEN:
        return buffer  # header still arriving
    if not plausible_header(buffer[:HEADER_LEN]):
        return skip_to_next_start(buffer)
    end = HEADER_LEN + bits(buffer[:HEADER_LEN], 8, 12) + 2
    if len(buffer) < end or buffer[end - 2] == 0x2A:
        return buffer  # body still arriving, or well-formed (split_stream takes it)
    return skip_to_next_start(buffer)


def enable_keepalive(writer: asyncio.StreamWriter) -> None:
    """Probe an idle device connection so one that died silently (lost coverage)
    is closed within ~10 minutes instead of holding a slot until the idle timeout."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, value in (("TCP_KEEPIDLE", 300), ("TCP_KEEPINTVL", 60), ("TCP_KEEPCNT", 5)):
        if hasattr(socket, name):
            sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)


async def raw_session(first: bytes, reader: asyncio.StreamReader, peer: str) -> None:
    buffer, total, closed = first, 0, False
    while True:
        # Take every complete packet, resyncing past garbage, before reading more.
        while True:
            packets, rest = split_stream(buffer)
            for packet in packets:
                total += 1
                try:
                    status = await asyncio.to_thread(store.save, packet, "tcp", peer)
                except Exception as error:  # keep the connection; the packet is logged below
                    status = f"store_error: {error}"
                event("tcp_packet", source=peer, imei=str(packet.imei), type=packet.type_name,
                      bytes=len(packet.raw), crc_ok=packet.crc_ok, status=status)
            # At end of stream nothing more will arrive, so a waiting partial header is garbage too.
            buffer = skip_to_next_start(rest) if closed and rest else resync(rest)
            if len(buffer) < len(rest):
                event("tcp_skipped_bytes", source=peer, count=len(rest) - len(buffer))
            if not buffer or len(buffer) == len(rest):
                break
        if closed:
            event("tcp_closed", source=peer, packets=total)
            return
        if len(buffer) > MAX_BUFFER:
            event("tcp_buffer_overflow", source=peer)
            return
        chunk = await asyncio.wait_for(reader.read(4096), RAW_IDLE_TIMEOUT)
        if chunk:
            buffer += chunk
        else:
            closed = True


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
        writer.close()
        return
    async with slots:
        try:
            first = await asyncio.wait_for(reader.read(1), FIRST_BYTE_TIMEOUT)
            if first == b"$":
                event("tcp_connected", source=peer)
                enable_keepalive(writer)
                await raw_session(first, reader, peer)
            elif first:
                await relay_to_broker(first, reader, writer)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()


async def main() -> None:
    server = await asyncio.start_server(handle, "0.0.0.0", LISTEN_PORT)
    event("gateway_listening", port=LISTEN_PORT, broker=f"{BROKER_HOST}:{BROKER_PORT}")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


if __name__ == "__main__":
    asyncio.run(main())
