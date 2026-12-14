
from scapy.all import *
import time

target = "192.168.20.10"
source = "192.168.10.10"
sport = 44444
dport = 80

# Step 1: Establish TCP connection
syn = IP(src=source, dst=target) / TCP(
    sport=sport, dport=dport, flags="S", seq=1000
)

print("Sending TCP SYN...")
synack = sr1(syn, iface="eth0", timeout=5, verbose=False)

if synack is None or not synack.haslayer(TCP):
    print("ERROR: No TCP SYN-ACK received. Stopping.")
    exit()

server_seq = synack[TCP].seq
server_ack = synack[TCP].ack

print("TCP SYN-ACK received.")

# Step 2: Complete TCP handshake
ack_packet = IP(src=source, dst=target) / TCP(
    sport=sport,
    dport=dport,
    flags="A",
    seq=server_ack,
    ack=server_seq + 1
)

send(ack_packet, iface="eth0", verbose=False)
time.sleep(0.5)

# Step 3: Construct HTTP request
http_request = (
    "GET / HTTP/1.1\r\n"
    "Host: 192.168.20.10\r\n"
    "User-Agent: Scapy-Fragment-Test\r\n"
    "Connection: close\r\n"
    "\r\n"
)

http_packet = IP(
    src=source, dst=target, id=12345
) / TCP(
    sport=sport,
    dport=dport,
    flags="PA",
    seq=server_ack,
    ack=server_seq + 1
) / Raw(load=http_request)

# Step 4: Fragment the IP packet
fragments = fragment(http_packet, fragsize=24)

print("Total IP fragments:", len(fragments))

# Step 5: Send fragments
for f in fragments:
    print(f.summary())
    send(f, iface="eth0", verbose=False)

print("Fragmented HTTP request sent.")

