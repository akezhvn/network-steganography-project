import sys
import time
from scapy.all import sniff, TCP, IP

# ── CONFIGURATION (must match sender.py) ────────────
LISTEN_PORT = 9999   # port on which we listen
MAGIC_KEY   = 0xACE2 # key for handshake verification
XOR_KEY     = 0x55   # key for XOR decryption
# ───────────────────────────────────────────────────────────

# ── SESSION STATE ────────────────────────────────────────
session = {
    "active":     False,  # is a message being received
    "salt":       None,   # salt for the current session
    "buffer":     {},     # dictionary {index: char} for assembling the message
    "handshakes": 0,      # counter for handshake packets
}
# ───────────────────────────────────────────────────────────


def decode_packet(seq_num: int) -> tuple[int, int]:
    """Extracts INDEX and DATA from Sequence Number.
    Salt is not needed — we simply take the lower 16 bits."""
    payload = seq_num & 0x0000FFFF  # remove SALT (upper 16 bits)
    index   = (payload >> 8) & 0xFF # bits 15-8 → sequential number
    data    = payload & 0xFF        # bits 7-0  → encrypted character
    return index, data


def process_packet(pkt):
    """Processes each captured packet."""
    global session

    # Basic validation: must be TCP with SYN flag to our port
    if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
        return
    if pkt[TCP].dport != LISTEN_PORT:
        return
    if "S" not in pkt[TCP].flags:
        return

    seq_num = pkt[TCP].seq

    # ── 1. Look for handshake packets ────────────────────────────────────
    if not session["active"]:
        # Extract the candidate salt from the upper 16 bits
        candidate_salt   = (seq_num >> 16) & 0xFFFF
        candidate_marker = seq_num & 0xFFFF
        expected_marker  = (candidate_salt ^ MAGIC_KEY) & 0xFFFF

        if candidate_marker == expected_marker:
            session["handshakes"] += 1
            print(f"[RECEIVER] Handshake {session['handshakes']}/3 "
                  f"| Salt: 0x{candidate_salt:04X} "
                  f"| SEQ: 0x{seq_num:08X}")

            # Wait for at least 2 out of 3 handshake packets for reliability
            if session["handshakes"] >= 2:
                session["active"] = True
                session["salt"]   = candidate_salt
                print("-" * 45)
                print(f"[RECEIVER] Session established. Receiving message...")
                print("-" * 45)
        return

    # ── 2. Receive data packets ─────────────────────────
    # Check if the packet is from our session (matches salt)
    packet_salt = (seq_num >> 16) & 0xFFFF
    if packet_salt != session["salt"]:
        return  # foreign packet — ignore

    index, encrypted_data = decode_packet(seq_num)

    # ── 3. Check for terminator ─────────────────────────────
    if encrypted_data == (0 ^ XOR_KEY):
        # Assemble the message by index (protection against reordering)
        message = ""
        for i in sorted(session["buffer"].keys()):
            message += session["buffer"][i]

        print(f"\n{'=' * 45}")
        print(f"[RECEIVER] Message received:")
        print(f"[RECEIVER] >>> {message} <<<")
        time.sleep(0.05)
        print(f"{'=' * 45}\n")

        # Reset the session for the next message
        session["active"]     = False
        session["salt"]       = None
        session["buffer"]     = {}
        session["handshakes"] = 0
        return

    # ── 4. Decode the character ────────────────────────────────
    char = chr(encrypted_data ^ XOR_KEY)  # XOR decryption
    session["buffer"][index] = char

    print(f"[{index:>3}] Received: '{char}' | SEQ: 0x{seq_num:08X}")


def start_receiver():
    print(f"[RECEIVER] Starting...")
    print(f"[RECEIVER] Listening on port : {LISTEN_PORT}")
    print(f"[RECEIVER] Awaiting handshake...")
    print("-" * 45)

    sniff(
        filter=f"tcp and dst port {LISTEN_PORT}",
        prn=process_packet,
        store=False,  # don't store packets in memory
        iface="eth0"
    )


if __name__ == "__main__":
    try:
        start_receiver()
    except KeyboardInterrupt:
        print("\n[!] Receiver stopped.")