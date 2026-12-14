
from scapy.all import *
import time

target = "192.168.20.10"
source = "192.168.10.10"
sport = 44445
dport = 80

# Step 1: Establish TCP connection
syn = IP(src=source, dst=target) / TCP(
    sport=sport, dport=dport, flags="S", seq=1000
)

print("Sending TCP SYN...")
synack = sr1(syn, iface="eth0", timeout=5, verbose=False)

if synack is None or not synack.haslayer(TCP):
    print("ERROR: No TCP SYN-ACK received.")
    exit()

server_seq = synack[TCP].seq
server_ack = synack[TCP].ack
client_seq = server_ack

print("TCP SYN-ACK received.")

# Step 2: Complete TCP handshake
ack = IP(src=source, dst=target) / TCP(
    sport=sport,
    dport=dport,
    flags="A",
    seq=client_seq,
    ack=server_seq + 1
)

send(ack, iface="eth0", verbose=False)
time.sleep(0.5)

# Step 3: Construct HTTP request
request = (
    "GET /safe HTTP/1.1\r\n"
    "Host: 192.168.20.10\r\n"
    "User-Agent: TCP-Overlap-Test\r\n"
    "Connection: close\r\n"
    "\r\n"
)

# Step 4: Send the first segment
first_payload = request[:12]

first_segment = IP(src=source, dst=target) / TCP(
    sport=sport,
    dport=dport,
    flags="PA",
    seq=client_seq,
    ack=server_seq + 1
) / Raw(load=first_payload)

print("Sending first TCP segment...")
send(first_segment, iface="eth0", verbose=False)

time.sleep(0.5)

# Step 5: Send conflicting overlapping segment
second_payload = "EVIL" + request[12:]

second_segment = IP(src=source, dst=target) / TCP(
    sport=sport,
    dport=dport,
    flags="PA",
    seq=client_seq + 8,
    ack=server_seq + 1
) / Raw(load=second_payload)

print("Sending overlapping TCP segment...")
send(second_segment, iface="eth0", verbose=False)

print("TCP overlap test packets sent.")
print("Source port:", sport)
print("Overlapping sequence range: 8-11")
print("First segment bytes:", repr(first_payload))
print("Second segment overlapping bytes:", repr(second_payload[:4]))

