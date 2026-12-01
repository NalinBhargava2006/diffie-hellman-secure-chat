"""Print this computer's address on the local network (used by host.bat).

Connecting a UDP socket sends no packets; it only makes the OS choose the
outgoing interface, whose address is what other laptops on the Wi-Fi use.
"""
import socket

try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("10.255.255.255", 1))
        print(s.getsockname()[0])
except OSError:
    pass
