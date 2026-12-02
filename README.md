# Shade Energy BMS ingestion and API

Device ingestion, API and database for the Shade Energy BMS monitoring platform. LTE modules send the vendor's binary "$...*" packets (see `Shade_energy_packet_structure.xlsx`) to port 1883, either as **raw TCP** (the current client setup) or inside **MQTT** publications. Both paths use the same decoder and land in the same tables, mapped to devices by the IMEI in the packet header.

## Message path

```text
LTE module ──raw TCP "$...*"──┐                      ┌─► raw_packets (registered IMEIs only)
                              ├─► gateway :1883 ──────┤
LTE module ──MQTT─────────────┘   (first byte decides)└─► Mosquitto ─► capture worker ─┐
                                                                                         ▼
                        telemetry_history · device_current_data.raw_data · devices.last_seen_at
                                                         │
                                         API :8000 ◄─────┘──► web dashboard
```

- `capture/tcp_gateway.py`: owns public port 1883. Every byte a device sends is logged as it arrives (hex, with millisecond timestamps) to stdout and `captures/gateway.jsonl` (rotated 50 MB x 20), then cut into packets by their length field, CRC-checked, decoded and stored; unparsable bytes are logged, never dropped silently, and any packet type is accepted. MQTT pass-through to Mosquitto is off by default (`GATEWAY_MQTT_RELAY=on` enables it; MQTT CONNECT payloads are never logged).
- `capture/vendor_packet.py`: the decoder (device info, telemetry, CAN). The telemetry sheet's bit layout is the correct one (IMEI at bits 25-74); a telemetry record is 59 bytes, not the 55 the sheet header says. Tests with captured packets: `cd capture && python -m unittest test_vendor_packet`.
- `capture/ingest.py`: stores a decoded packet. Duplicate resends (the spec has no acknowledgement, so modules resend) are dropped by content hash. Packets from unregistered IMEIs, or with a bad checksum, are dropped without being stored or shown anywhere; the gateway logs one `tcp_packet` line with status `unknown_imei` or `bad_crc`. Device clocks that are unset (2026-07-27) are replaced by arrival time.
- `capture/listener.py`: subscribes to every MQTT topic, logs each message to `captures/messages.jsonl`, and stores vendor packets published over MQTT through the same decoder.
- `capture/pcap_packets.py`, `capture/vendor_packet.py <pcap>`: decode packets from a tcpdump capture of port 1883, for diagnosing devices that do not connect.

CAN frames (packet type 6) are stored raw; decoding their signals with `IOT_CAN_Msg.xlsx` into pack voltage, current and SoC is the next step once a module sends them.

## Run locally

```sh
cp .env.example .env
```

Edit `.env` and set long, unique values for `MQTT_PASSWORD` and `MQTT_CAPTURE_PASSWORD`. Then start the service:

```sh
docker compose up --build -d
docker compose ps
```

The broker is bound to `127.0.0.1:1883` by default, so it is reachable only from this machine. `MQTT_USERNAME` and `MQTT_PASSWORD` are for a test publisher/LTE unit. The `MQTT_CAPTURE_*` credentials are internal to the capture worker; never enter those on the LTE unit.

Publish the synthetic examples and inspect the capture:

```sh
docker compose exec capture python publish_can_probe.py
docker compose logs --since=2m capture
tail -n 10 captures/messages.jsonl
```

The synthetic CAN examples exercise JSON, binary and hex-text payload capture. They are not vendor packets and do not validate the provider's decoder.

## Put this in a GitHub repository

Create an empty GitHub repository, then from this directory:

```sh
git init -b main
git add .
git status --short
```

Before committing, confirm `.env`, `captures/` and `mosquitto-data/` are absent from the staged files. They contain credentials or captured data and are ignored by `.gitignore`.

```sh
git commit -m "Initial standalone MQTT ingestion service"
git remote add origin <your-github-repository-url>
git push -u origin main
```

## Deploy on an Ubuntu EC2 server

1. **Confirm the LTE connection requirements with the provider first.** Ask for MQTT version, TLS support and port, broker hostname/IP fields, authentication format, topic format, QoS, keepalive, reconnect behavior, payload representation, and whether the LTE network has a fixed public source IP or private APN. Also confirm whether the module verifies the broker certificate. The current service configuration is plaintext MQTT on port 1883; credentials and battery data are not encrypted on that connection.
2. Create or select an EC2 instance and attach a security group. Keep SSH (22) restricted to your own IP. Do not open MQTT/1883 to `0.0.0.0/0`. If the provider supplies a fixed source IP, allow only that address for the pilot; otherwise, configure TLS before accepting traffic over the public internet. AWS security groups can restrict inbound rules by source IP: [AWS security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).
3. Install Docker Engine and the Compose plugin using Docker's official Ubuntu instructions: [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) and [Compose plugin](https://docs.docker.com/compose/install/linux/). Verify with `docker --version` and `docker compose version`.
4. Clone the GitHub repository and create server-only credentials:

   ```sh
   git clone <your-github-repository-url> bms-mqtt-ingestion
   cd bms-mqtt-ingestion
   cp .env.example .env
   nano .env
   chmod 600 .env
   ```

   Set strong, unique credentials. Set `MQTT_BIND_ADDRESS=0.0.0.0` only when you have configured the security group for the agreed source and connection method. The public endpoint is the EC2 Elastic IP or a DNS name pointing to it; the LTE unit uses that endpoint, port `1883`, and the test-device account. Do not use `127.0.0.1` on the LTE unit.
5. Start it as a persistent Docker service:

   ```sh
   docker compose up --build -d
   docker compose ps
   docker compose logs --tail=100 broker capture
   ```

   Both containers have a restart policy, so Docker restarts them after a server reboot. Captures and broker persistence live in local ignored directories. Set up a backup/retention policy before using real customer traffic.
6. Test from the server before connecting the LTE unit:

   ```sh
   docker compose exec capture python publish_can_probe.py
   docker compose logs --since=2m capture
   tail -n 10 captures/messages.jsonl
   ```

   Then configure the LTE unit with the public DNS/IP, agreed port, MQTT username/password, topic, and TLS setting. Watch for its connection in `docker compose logs -f broker capture`; incoming publications should appear in `captures/messages.jsonl` with topic, byte length, base64, and hex. The capture worker subscribes to `#`, so it can reveal the device's topic layout.

## Day-to-day commands

```sh
docker compose logs -f broker capture  # live service logs
docker compose ps                      # container state
docker compose restart                 # restart both containers
docker compose down                    # stop containers; data directories remain
```

Raw captures may include IMEI, GPS and battery telemetry. Treat them as sensitive customer data. The broker logs may show publisher client IDs and source addresses; neither should be assumed to be the BMS identity. The packet IMEI is the expected device identity after the provider framing is validated.
