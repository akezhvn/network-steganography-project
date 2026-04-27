from scapy.all import sniff, TCP, IP
from collections import defaultdict
import time

# ── CONFIGURATION ────────────────────────────────────────
LISTEN_PORT = 9999   # port we are monitoring
MAGIC_KEY   = 0xACE1 # same key as sender/receiver
XOR_KEY     = 0x55   # XOR key — detector knows it as part of the attack signature
WINDOW_SIZE = 10     # how many packets we analyze at a time
THRESHOLD   = 0.85   # suspicion threshold (85%)
# ───────────────────────────────────────────────────────────

# ── STATISTICS ──────────────────────────────────────────────
stats = {
    "total":      0,   # total packets caught
    "suspicious": 0,   # suspicious packets
    "sessions":   {},  # detected sessions {salt: count}
    "seq_window": [],  # sliding window of SEQ numbers
}
# ───────────────────────────────────────────────────────────


def check_handshake(seq_num: int) -> tuple[bool, int]:
    """Checks if the packet is a handshake packet for a steganographic session.
    Returns (is_handshake, salt)."""
    candidate_salt   = (seq_num >> 16) & 0xFFFF
    candidate_marker = seq_num & 0xFFFF
    expected_marker  = (candidate_salt ^ MAGIC_KEY) & 0xFFFF
    return candidate_marker == expected_marker, candidate_salt


def check_seq_anomaly(seq_num: int, salt: int) -> bool:
    """Checks for anomalies in the Sequence Number.

    Feature 1: the decrypted DATA byte is a printable ASCII character.
               The detector knows the XOR_KEY as part of the attack signature,
               so it can decrypt and verify.

    Feature 2: the upper 16 bits match the salt of an active session —
               a pattern typical of steganographic traffic.
    """
    data_byte        = seq_num & 0xFF
    decrypted_byte   = data_byte ^ XOR_KEY          # decrypt
    is_printable     = 32 <= decrypted_byte <= 126   # now we can check if it's a printable ASCII character
    packet_salt      = (seq_num >> 16) & 0xFFFF
    salt_matches     = packet_salt == salt
    return is_printable and salt_matches


def analyze_window() -> float:
    """Analyzes the sliding window of packets.
    Returns the ratio of packets with the same SALT (0.0 - 1.0)."""
    if not stats["seq_window"]:
        return 0.0
    salts            = [(seq >> 16) & 0xFFFF for seq in stats["seq_window"]]
    most_common_salt = max(set(salts), key=salts.count)
    return salts.count(most_common_salt) / len(salts)


def process_packet(pkt):
    """Analyzes each caught packet."""
    if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
        return
    if pkt[TCP].dport != LISTEN_PORT:
        return
    if "S" not in pkt[TCP].flags:
        return

    seq_num = pkt[TCP].seq
    src_ip  = pkt[IP].src
    stats["total"] += 1

    # ── 1. Check for handshake packets ───────────────────────────────
    is_handshake, salt = check_handshake(seq_num)

    if is_handshake:
        stats["suspicious"] += 1

        if salt not in stats["sessions"]:
            stats["sessions"][salt] = 0
            print(f"\n[DETECTOR] ⚠️  NEW SESSION DETECTED!")
            print(f"[DETECTOR] Source  : {src_ip}")
            print(f"[DETECTOR] Salt      : 0x{salt:04X}")
            print(f"[DETECTOR] SEQ       : 0x{seq_num:08X}")
            print("-" * 45)

        stats["sessions"][salt] += 1
        return

    # ── 2. Analyze data packets ────────────────────────────
    # Look for an active session by salt
    active_salt = None
    for s in stats["sessions"]:
        if (seq_num >> 16) & 0xFFFF == s:
            active_salt = s
            break

    if active_salt is not None:
        stats["seq_window"].append(seq_num)
        if len(stats["seq_window"]) > WINDOW_SIZE:
            stats["seq_window"].pop(0)

        if check_seq_anomaly(seq_num, active_salt):
            stats["suspicious"] += 1
            data_byte      = seq_num & 0xFF
            decrypted_byte = data_byte ^ XOR_KEY
            index          = (seq_num >> 8) & 0xFF

            print(f"[DETECTOR] Packet #{index:>3} "
                  f"| SEQ: 0x{seq_num:08X} "
                  f"| Decrypted: '{chr(decrypted_byte)}' ✓")

        # Analyze the window every WINDOW_SIZE packets
        if len(stats["seq_window"]) == WINDOW_SIZE:
            ratio = analyze_window()
            if ratio >= THRESHOLD:
                print(f"\n[DETECTOR] 🚨 HIGH PROBABILITY OF STEGANOGRAPHY!")
                print(f"[DETECTOR] {ratio*100:.0f}% of packets have the same SALT")
                print(f"[DETECTOR] Suspicious: "
                      f"{stats['suspicious']}/{stats['total']}")
                print("-" * 45)


def print_summary():
    """Final summary report when the detector is stopped."""
    print(f"\n{'=' * 45}")
    print(f"[DETECTOR] FINAL REPORT")
    print(f"{'=' * 45}")
    print(f"Total packets    : {stats['total']}")
    print(f"Suspicious       : {stats['suspicious']}")
    if stats["total"] > 0:
        ratio = stats["suspicious"] / stats["total"] * 100
        print(f"Percentage         : {ratio:.1f}%")
    print(f"Sessions found    : {len(stats['sessions'])}")
    for salt, count in stats["sessions"].items():
        print(f"  → Salt 0x{salt:04X} : {count} handshake packets")
    print(f"{'=' * 45}")


def start_detector():
    print(f"[DETECTOR] Starting traffic analyzer...")
    print(f"[DETECTOR] Monitoring port : {LISTEN_PORT}")
    print(f"[DETECTOR] Alert threshold  : {THRESHOLD*100:.0f}%")
    print(f"[DETECTOR] Analysis window   : {WINDOW_SIZE} packets")
    print("-" * 45)

    sniff(
        filter=f"tcp and dst port {LISTEN_PORT}",
        prn=process_packet,
        store=False,
        iface="eth0"
    )


if __name__ == "__main__":
    try:
        start_detector()
    except KeyboardInterrupt:
        print_summary()
        print("\n[!] Detector stopped.")