from scapy.all import *
import time

target = "192.168.20.10"
source = "192.168.10.10"
sport = 44448
dport = 80

print("[1] Establishing TCP connection...")

syn = IP(src=source, dst=target) / TCP(
    sport=sport, dport=dport, flags="S", seq=5000
)

synack = sr1(syn, iface="eth0", timeout=5, verbose=False)

if synack is None or not synack.haslayer(TCP):
    print("ERROR: No SYN-ACK received.")
    exit()

server_seq = synack[TCP].seq
client_seq = synack[TCP].ack

ack = IP(src=source, dst=target) / TCP(
    sport=sport,
    dport=dport,
    flags="A",
    seq=client_seq,
    ack=server_seq + 1
)

send(ack, iface="eth0", verbose=False)
time.sleep(0.5)

print("[2] Constructing HTTP request...")

request = (
    "GET / HTTP/1.1\r\n"
    "Host: 192.168.20.10\r\n"
    "User-Agent: Combined-Evasion-Test\r\n"
    "Connection: close\r\n"
    "\r\n"
)

segments = [
    request[:24],
    request[24:48],
    request[48:]
]

seq = client_seq

for index, payload in enumerate(segments):
    tcp_packet = IP(src=source, dst=target, id=1000 + index) / TCP(
        sport=sport,
        dport=dport,
        flags="PA",
        seq=seq,
        ack=server_seq + 1
    ) / Raw(load=payload)

    print("[3] Sending TCP segment", index + 1)

    fragments = fragment(tcp_packet, fragsize=24)

    for packet in fragments:
        send(packet, iface="eth0", verbose=False)

    seq += len(payload)
    time.sleep(0.5)

print("[4] Combined test packets sent.")
print("Source port:", sport)
print("User-Agent: Combined-Evasion-Test")
