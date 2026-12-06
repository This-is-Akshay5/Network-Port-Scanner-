#!/usr/bin/env python3
"""Test-only network fixtures for scripts/integration-live.sh.

These are real servers, not mocks of the scanner: an mDNS responder (DNS wire
format on 224.0.0.251:5353), an SSDP responder (M-SEARCH/HTTP on
239.255.255.250:1900) and a UDP echo. They exist only for the isolated live
verification topology and are never part of the scanner distribution.

Usage:
    live_responders.py udp <local-ip> <port>
    live_responders.py mdns <local-ip>
    live_responders.py ssdp <local-ip>
"""
import socket
import struct
import sys

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900


def dns_name(labels):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"


# One PTR answer for _http._tcp.local, authoritative response (QR + AA).
MDNS_RESPONSE = (
    struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    + b"\x00"
    + struct.pack("!HHIH", 12, 1, 120, len(dns_name(["nps-live", "_http", "_tcp", "local"])))
    + dns_name(["nps-live", "_http", "_tcp", "local"])
)


def ssdp_response(local_ip):
    body = (
        "HTTP/1.1 200 OK\r\n"
        "CACHE-CONTROL: max-age=1800\r\n"
        "ST: upnp:rootdevice\r\n"
        "USN: uuid:nps-live::upnp:rootdevice\r\n"
        f"LOCATION: http://{local_ip}:8000/description.xml\r\n"
        "SERVER: nps-live/1.0 UPnP/1.1\r\n"
        "\r\n"
    )
    return body.encode("ascii")


def multicast_socket(group, port, local_ip):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Linux delivers multicast datagrams only to a wildcard-bound socket (or one
    # bound to the group). The interface is selected by the membership and the
    # outgoing interface address, not by the bind address.
    sock.bind(("", port))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                   socket.inet_aton(group) + socket.inet_aton(local_ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                    socket.inet_aton(local_ip))
    return sock


def serve_mdns(local_ip):
    sock = multicast_socket(MDNS_GROUP, MDNS_PORT, local_ip)
    print(f"mDNS responder bound to {local_ip}:{MDNS_PORT}", flush=True)
    while True:
        data, peer = sock.recvfrom(9000)
        print(f"mDNS packet {len(data)} bytes from {peer[0]}:{peer[1]}", flush=True)
        if len(data) < 12 or (data[2] & 0x80):
            continue  # only answer genuine queries, never our own response
        sock.sendto(MDNS_RESPONSE, (MDNS_GROUP, MDNS_PORT))
        print("mDNS response sent", flush=True)


def serve_ssdp(local_ip):
    sock = multicast_socket(SSDP_GROUP, SSDP_PORT, local_ip)
    print(f"SSDP responder bound to {local_ip}:{SSDP_PORT}", flush=True)
    while True:
        data, peer = sock.recvfrom(9000)
        print(f"SSDP packet {len(data)} bytes from {peer[0]}:{peer[1]}", flush=True)
        if not data.startswith(b"M-SEARCH"):
            continue
        sock.sendto(ssdp_response(local_ip), (SSDP_GROUP, SSDP_PORT))
        print("SSDP response sent", flush=True)


def serve_udp(local_ip, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local_ip, port))
    print(f"UDP echo bound to {local_ip}:{port}", flush=True)
    while True:
        _, peer = sock.recvfrom(9000)
        sock.sendto(b"nps-live-udp", peer)


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    mode, local_ip = argv[1], argv[2]
    if mode == "mdns":
        serve_mdns(local_ip)
    elif mode == "ssdp":
        serve_ssdp(local_ip)
    elif mode == "udp" and len(argv) >= 4:
        serve_udp(local_ip, int(argv[3]))
    else:
        print(f"unknown mode: {mode}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
