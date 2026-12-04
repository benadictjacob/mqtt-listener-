FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY listener.py publish_can_probe.py simulate_device.py vendor_packet.py pcap_packets.py ingest.py tcp_gateway.py can_signals.py redecode_can.py ./

CMD ["python", "listener.py"]
