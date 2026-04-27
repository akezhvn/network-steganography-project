import random
import time
import sys
from scapy.all import IP, TCP, send, conf


conf.verb = 0
TARGET_IP   = "172.18.0.3"  # IP address of the receiver container (must match docker-compose.yml)
TARGET_PORT = 9999           # Destination port (must match receiver.py and detector.py)
DELAY       = 0.1            # Delay (sec) for IDS evasion
MAGIC_KEY   = 0xACE2       # Key for dynamic marker
XOR_KEY     = 0x55           # Key for XOR encryption


#SALT_LIST = [0x1337, 0xABCD, 0x9999] 


def encode_message(message: str):
    """
    Encodes the message into a sequence of hidden TCP Sequence Numbers.

    SEQ Structure (32 bits):
    [ SALT (16 bits) ][ INDEX (8 bits) ][ DATA (8 bits) ]

    - SALT  : random offset, unique for each session
    - INDEX : sequential number of the character (protection against packet reordering)
    - DATA  : ASCII code of the character, encrypted with XOR
    """
    MAX_SIZE = 250
    if len(message) > MAX_SIZE:
        print(f"[!] Message truncated to {MAX_SIZE} characters.")
        message = message[:MAX_SIZE]

    # Generate a random salt for this session (16 bits)
    salt = random.randint(0x1000, 0xE000)

    #    Receiver knows MAGIC_KEY and can compute the marker from the salt
    magic_marker = (salt ^ MAGIC_KEY) & 0xFFFF

    encoded_packets = []

    # 3. Handshake packets — we send the salt to the receiver
    #    3 identical packets to increase reliability (receiver waits for 2 out of 3)
    handshake_seq = (salt << 16) | magic_marker
    for _ in range(3):
        encoded_packets.append(handshake_seq)

    # 4. Data packets with XOR encryption
    for index, ch in enumerate(message):
        encrypted_char = ord(ch) ^ XOR_KEY  # encrypt the character
        stealth_seq = (salt << 16) | (index << 8) | encrypted_char
        encoded_packets.append(stealth_seq)
        

    # 5. Terminator — DATA = 0 ^ XOR_KEY (receiver knows XOR_KEY)
    terminator_seq = (salt << 16) | (len(message) << 8) | (0 ^ XOR_KEY)
    encoded_packets.append(terminator_seq)

    return salt, encoded_packets


def send_secret(message: str):
    salt, packets = encode_message(message)

    print(f"[SENDER] Initializing session...")
    print(f"[SENDER] Target      : {TARGET_IP}:{TARGET_PORT}")
    print(f"[SENDER] Salt      : 0x{salt:04X}")
    print(f"[SENDER] Message : '{message}'")
    print("-" * 45)

    for i, seq_num in enumerate(packets):
        pkt = IP(dst=TARGET_IP) / TCP(
            sport=random.randint(49152, 65535),  # random ephemeral port
            dport=TARGET_PORT,
            seq=seq_num,
            flags="S"
        )

        send(pkt, verbose=False)

        # Logging
        if i < 3:
            print(f"[SENDER] Handshake {i+1}/3  | SEQ: 0x{seq_num:08X}")
        elif i == len(packets) - 1:
            print(f"[SENDER] Terminator    | SEQ: 0x{seq_num:08X}")
        else:
            # Decode the character directly from SEQ — more reliable than string index
            actual_char = chr((seq_num & 0xFF) ^ XOR_KEY)
            print(f"[{i-2:>3}] Sent: '{actual_char}' | SEQ: 0x{seq_num:08X}")

        time.sleep(DELAY)

    print("-" * 45)
    print("[SENDER] Transmission completed successfully.")
    
if __name__ == "__main__":
    # Ждем немного, чтобы ресивер успел запуститься
    time.sleep(2) 
    
    print("=== Stealth Sender Terminal ===")
    print("Type 'exit' to quit.")

    while True:
        # Теперь ты вводишь сообщение сам
        user_msg = input("\n[#] Enter secret message to send: ")
        
        if user_msg.lower() == 'exit':
            break
            
        if not user_msg:
            continue

        # Отправляем сообщение
        send_secret(user_msg) # Убедись, что IP верный
        print(f"[OK] Message '{user_msg}' transmitted.")
#if __name__ == "__main__":
 #   msg = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else "Covert Channel"
  #  try:
   #     send_secret(msg)
    #except KeyboardInterrupt:
     #   print("\n[!] Transmission interrupted by user.")