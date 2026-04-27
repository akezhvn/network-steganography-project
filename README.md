# Network Steganography: The SEQ Strategy
**Boston University | Data Analytics 2026**

## Description
This project implements a stealthy communication channel by hijacking the TCP Sequence Number (ISN). It bypasses standard firewalls and IDS by masking data as network entropy.

## Features
- **Bit Surgery:** Custom 32-bit packing (Salt/Index/Data).
- **Salt Rotation:** Dynamic salt changes to defeat statistical analysis.
- **Dockerized:** Fully isolated environment for testing and simulation.

## How to Run
1. `docker compose up --build`
2. In a new terminal: `docker attach stealth_sender`
3. Type your secret message!
Make sure target ip address is same in sender.py and receiver.py
The salt in both send and receiver files are undetectable by detector by default unless you make add same salt to detector.
Project cretaed for research purposes.
