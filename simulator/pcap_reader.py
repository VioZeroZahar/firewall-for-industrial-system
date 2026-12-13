from collections import Counter
from scapy.all import PcapReader, IP, TCP
from datetime import datetime, timezone
from firewall.firewall import MALFORMED_OPERATION, STACKED_OPERATION
from firewall.packet import Packet

class PcapReaderService:
    # max_messages_per_segment: a segment with more Modbus messages than this is
    # blocked as a whole (stacked frames). None = no limit.
    def __init__(self, file_path, max_messages_per_segment=None):
        self.file_path = file_path
        self.max_messages_per_segment = max_messages_per_segment
        # Counters filled by inspect_capture: packets read, traffic that is not
        # Modbus, malformed port 502 segments, segments with several messages.
        self.stats = Counter()

    # Reads Modbus TCP frames from one TCP payload. Returns the decoded messages
    # and the number of bytes that could not be decoded (0 = payload is clean).
    def _parse_frames(self, payload):
        messages = []
        offset = 0

        while len(payload) - offset >= 8:
            transaction_id = int.from_bytes(payload[offset:offset+2], "big")

            protocol_id = int.from_bytes(payload[offset + 2:offset + 4], "big")

            length = int.from_bytes(payload[offset + 4:offset + 6], "big")

            total_length = 6 + length

            if (
                protocol_id != 0
                or length < 2
                or total_length > len(payload) - offset
            ):
                break

            function_code = payload[offset + 7]
            base_code = function_code & 0x7F

            if base_code in [1, 2, 3, 4]:
                operation = "READ"
            elif base_code in [5, 6, 15, 16, 22]:
                operation = "WRITE"
            elif base_code == 23:
                operation = "READ_WRITE"
            else:
                operation = "OTHER"

            messages.append({
                "transaction_id": transaction_id,
                "function_code": function_code,
                "operation": operation
            })

            offset += total_length

        return messages, len(payload) - offset

    # Identifica mesajele Modbus TCP.
    def decode_modbus_payload(self, payload):
        return self._parse_frames(payload)[0]

    def create_packet(self, captured_packet, message):
        source_port = captured_packet[TCP].sport
        destination_port = captured_packet[TCP].dport

        if destination_port == 502:
            direction = "SCADA_TO_PLC"
        elif source_port == 502:
            direction = "PLC_TO_SCADA"
        else:
            direction = "UNKNOWN"

        return Packet(
            source_ip=captured_packet[IP].src,
            destination_ip=captured_packet[IP].dst,
            protocol="MODBUS",
            source_port=source_port,
            destination_port=destination_port,
            operation=message["operation"],
            direction=direction,
            # UTC (without time zone info), so results do not depend on the
            # time zone of the computer that runs the analysis.
            timestamp=datetime.fromtimestamp(
                float(captured_packet.time), tz=timezone.utc
            ).replace(tzinfo=None),
            function_code=message["function_code"],
            transaction_id=message["transaction_id"]
        )

    # Analizeaza captura. max_packets=None citeste toata captura.
    # verbose=False nu mai afiseaza fiecare mesaj (folosit la evaluarea datasetului).
    def inspect_capture(
        self,
        firewall,
        max_packets=5000,
        max_messages=30,
        verbose=True
    ):
        self.stats = Counter()
        messages_found = 0
        decisions = []

        with PcapReader(self.file_path) as capture:
            for captured_packet in capture:
                if (
                    max_packets is not None
                    and self.stats["packets_scanned"] >= max_packets
                ):
                    break

                self.stats["packets_scanned"] += 1

                if IP not in captured_packet or TCP not in captured_packet:
                    self.stats["not_ipv4_tcp"] += 1
                    continue

                if (
                    captured_packet[TCP].sport != 502
                    and captured_packet[TCP].dport != 502
                ):
                    self.stats["tcp_other_port"] += 1
                    continue

                payload = bytes(captured_packet[TCP].payload)

                if not payload:
                    continue

                messages, undecoded_bytes = self._parse_frames(payload)

                if undecoded_bytes:
                    # Fail closed: a segment that is not made only of complete,
                    # valid Modbus frames is blocked as a whole. Without TCP
                    # reassembly, a legitimate message split over two segments
                    # would also end up here (known limitation).
                    self.stats["port502_malformed"] += 1
                    messages = [{
                        "transaction_id": None,
                        "function_code": None,
                        "operation": MALFORMED_OPERATION
                    }]
                elif len(messages) > 1:
                    self.stats["stacked_segments"] += 1

                    if (
                        self.max_messages_per_segment is not None
                        and len(messages) > self.max_messages_per_segment
                    ):
                        messages = [{
                            "transaction_id": None,
                            "function_code": None,
                            "operation": STACKED_OPERATION
                        }]

                for message in messages:
                    packet=self.create_packet(captured_packet, message)

                    decision = firewall.inspect_packet(packet)

                    if verbose:
                        print()
                        print(f"Packet: {packet}")
                        print(f"Function code: {packet.function_code}")
                        print(f"Transaction ID: {packet.transaction_id}")
                        print(f"Firewall action: {decision['action']}")
                        print(f"Reason: {decision['reason']}")

                    decisions.append({
                        "packet": packet,
                        "decision": decision
                    })

                    messages_found += 1

                    if messages_found >= max_messages:
                        break

                if messages_found >= max_messages:
                    break

        if verbose:
            print()
            print(f"Packets analyzed: {self.stats['packets_scanned']}")
            print(f"MODBUS messages identified: {messages_found}")
            print(f"Malformed port 502 segments: {self.stats['port502_malformed']}")

        return decisions
