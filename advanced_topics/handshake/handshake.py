import hashlib

with open("advanced_topics/handshake/wordlist.txt", "rb") as f:
    wordlist = f.readlines()
    # print(wordlist)

password = "MyTestPassword"
ssid = "cns-lab"

pmk = hashlib.pbkdf2_hmac(
    "sha1",
    password.encode(),
    ssid.encode(),
    4096,
    dklen=32
)

from scapy.all import rdpcap

packets = rdpcap("advanced_topics/handshake/handshake.pcap")

for packet in packets:
    print(packet.summary())
# print("PMK:", pmk.hex())