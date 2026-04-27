FROM python:3.11-slim

# Устанавливаем системные зависимости для Scapy
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Устанавливаем Scapy
RUN pip install scapy

WORKDIR /app
COPY receiver.py .

CMD ["python", "receiver.py"]
