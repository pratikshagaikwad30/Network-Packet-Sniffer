
import socket
import struct
from datetime import datetime
from collections import Counter

# Wi-Fi IPv4 address
HOST = "10.244.114.253"

LOG_FILE = "network_log.txt"

stats = Counter()

def parse_packet(packet):
    if len(packet) < 20:
        return None

    # IPv4 Header
    version_ihl = packet[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    if version != 4 or len(packet) < ihl:
        return None

    total_length = struct.unpack("!H", packet[2:4])[0]
    protocol = packet[9]

    source_ip = socket.inet_ntoa(packet[12:16])
    destination_ip = socket.inet_ntoa(packet[16:20])

    protocol_name = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }.get(protocol, f"OTHER ({protocol})")

    source_port = "-"
    destination_port = "-"
    payload_length = 0

    # TCP Header
    if protocol == 6 and len(packet) >= ihl + 20:
        source_port, destination_port = struct.unpack(
            "!HH", packet[ihl:ihl + 4]
        )

        tcp_header_length = (packet[ihl + 12] >> 4) * 4
        payload_length = max(
            0, total_length - ihl - tcp_header_length
        )

    # UDP Header
    elif protocol == 17 and len(packet) >= ihl + 8:
        source_port, destination_port = struct.unpack(
            "!HH", packet[ihl:ihl + 4]
        )

        udp_length = struct.unpack(
            "!H", packet[ihl + 4:ihl + 6]
        )[0]

        payload_length = max(0, udp_length - 8)

    return {
        "source": source_ip,
        "destination": destination_ip,
        "protocol": protocol_name,
        "source_port": source_port,
        "destination_port": destination_port,
        "payload_length": payload_length
    }


def main():
    print("Starting Network Packet Sniffer...")
    print("Interface IP:", HOST)
    print("Press Ctrl+C to stop.\n")

    try:
        sniffer = socket.socket(
            socket.AF_INET,
            socket.SOCK_RAW,
            socket.IPPROTO_IP
        )

        sniffer.bind((HOST, 0))

        sniffer.setsockopt(
            socket.IPPROTO_IP,
            socket.IP_HDRINCL,
            1
        )

        sniffer.ioctl(
            socket.SIO_RCVALL,
            socket.RCVALL_ON
        )

        print("Packet capture started successfully!\n")

        with open(LOG_FILE, "w", encoding="utf-8") as log:

            while True:
                packet, address = sniffer.recvfrom(65535)

                details = parse_packet(packet)

                if details is None:
                    continue

                stats[details["protocol"]] += 1

                entry = (
                    f"[{datetime.now()}] "
                    f"{details['source']} -> "
                    f"{details['destination']} | "
                    f"Protocol: {details['protocol']} | "
                    f"Source Port: {details['source_port']} | "
                    f"Destination Port: {details['destination_port']} | "
                    f"Payload Length: {details['payload_length']} bytes"
                )

                print(entry)
                log.write(entry + "\n")
                log.flush()

    except PermissionError:
        print("Error: Run PowerShell as Administrator.")

    except KeyboardInterrupt:
        print("\nPacket capture stopped.")

    except OSError as error:
        print("Socket error:", error)

    finally:
        if 'sniffer' in locals():
            try:
                sniffer.ioctl(
                    socket.SIO_RCVALL,
                    socket.RCVALL_OFF
                )
            except OSError:
                pass
            sniffer.close()

        print("\nProtocol Statistics:")
        for protocol, count in stats.items():
            print(f"{protocol}: {count} packets")

        with open(LOG_FILE, "a", encoding="utf-8") as log:
            log.write("\n--- Protocol Statistics ---\n")
            for protocol, count in stats.items():
                log.write(f"{protocol}: {count} packets\n")

        print("\nLog saved to:", LOG_FILE)


if __name__ == "__main__":
    main()
