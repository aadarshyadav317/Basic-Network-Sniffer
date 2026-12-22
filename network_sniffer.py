
from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "Other"

        print("\n--- Packet Captured ---")
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        print("Protocol:", protocol)
        print("Packet Size:", len(packet), "bytes")


print("Basic Network Sniffer Started...")
print("Press CTRL+C to stop.")

try:
    sniff(prn=packet_callback, store=False)

except KeyboardInterrupt:
    print("\nNetwork Sniffer Stopped.")
