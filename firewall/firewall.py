from collections import deque
from datetime import timedelta

from firewall.packet import Packet
from firewall.rules import FirewallRule
from firewall.logger import FirewallLogger

# Operation name given to a port 502 segment that is not made only of complete,
# valid Modbus frames. The PCAP reader creates such packets; the firewall always
# blocks them (fail closed).
MALFORMED_OPERATION = "MALFORMED"

# Operation name given to a segment that carries more Modbus messages than the
# reader allows (stacked frames). The firewall always blocks it.
STACKED_OPERATION = "STACKED"

class Firewall:
    # Inițializează firewall-ul cu regulile, politica implicită și logger-ul.
    # max_requests_per_window / max_writes_per_window: rate limits for one source
    # and one destination, counted in a sliding window of rate_window seconds
    # (None = no limit).
    def __init__(
        self,
        rules: list[FirewallRule],
        default_action: str = "BLOCK",
        logger: FirewallLogger = None,
        request_timeout: float = 30.0,
        max_requests_per_window: int | None = None,
        max_writes_per_window: int | None = None,
        rate_window: float = 1.0
    ):
        if request_timeout <=0:
            raise ValueError("request_timeout must be greater than 0")

        if rate_window <= 0:
            raise ValueError("rate_window must be greater than 0")

        self.rules = rules
        self.default_action = default_action.upper()
        self.logger = logger if logger is not None else FirewallLogger()
        self.request_timeout = request_timeout
        self.authorized_requests = {}
        self.max_requests_per_window = max_requests_per_window
        self.max_writes_per_window = max_writes_per_window
        self.rate_window = rate_window
        self._request_times = {}
        self._write_times = {}

    def _request_key(self, packet: Packet):
        return (
            packet.source_ip,
            packet.destination_ip,
            packet.source_port,
            packet.destination_port,
            packet.transaction_id
        )

    # Expiry is measured with the packet timestamps (capture time), not with the
    # computer clock, so analysing a PCAP offline behaves like the real traffic.
    def _remove_expired_requests(self, current_time):
        expired_keys = [
            key
            for key, request_data in self.authorized_requests.items()
            if (current_time - request_data["created_at"]).total_seconds()
            >= self.request_timeout
        ]

        for key in expired_keys:
            self.authorized_requests.pop(key, None)

    # Records the packet time and tells if the limit is passed inside the window.
    # Blocked requests are counted too, so a flood stays blocked until it stops.
    def _count_in_window(self, times_by_pair, pair, moment, limit):
        times = times_by_pair.setdefault(pair, deque())
        window = timedelta(seconds=self.rate_window)

        while times and moment - times[0] > window:
            times.popleft()

        times.append(moment)

        return limit is not None and len(times) > limit

    def _rate_limit_exceeded(self, packet: Packet):
        if self.max_requests_per_window is None and self.max_writes_per_window is None:
            return False

        pair = (packet.source_ip, packet.destination_ip)

        too_many_requests = self._count_in_window(
            self._request_times, pair, packet.timestamp, self.max_requests_per_window
        )
        too_many_writes = False

        if packet.operation == "WRITE":
            too_many_writes = self._count_in_window(
                self._write_times, pair, packet.timestamp, self.max_writes_per_window
            )

        return too_many_requests or too_many_writes

    def _response_matches_authorized_request(self, packet: Packet):
        if packet.direction != "PLC_TO_SCADA":
            return False

        if packet.transaction_id is None:
            return False

        request_key = (
            packet.destination_ip,
            packet.source_ip,
            packet.destination_port,
            packet.source_port,
            packet.transaction_id
        )

        request_data=self.authorized_requests.get(request_key)

        if request_data is None:
            return False

        response_function=packet.function_code

        if response_function is None:
            return False

        request_function = request_data["function_code"]

        is_exception=bool(response_function & 0x80)
        expected_function=request_function & 0x7F

        if is_exception:
            return (response_function & 0x7F) == expected_function

        return response_function == expected_function

    def _is_unsolicited_response(self, packet: Packet):
        if packet.direction != "PLC_TO_SCADA":
            return False

        return not self._response_matches_authorized_request(packet)

    def _block(self, packet: Packet, reason: str):
        decision = {
            "action": "BLOCK",
            "rule": None,
            "reason": reason
        }

        self.logger.log_decision(packet, decision)
        return decision

    def inspect_packet(self, packet: Packet):
        self._remove_expired_requests(packet.timestamp)

        if packet.operation == MALFORMED_OPERATION:
            return self._block(packet, "MALFORMED_MODBUS_FRAME")

        if packet.operation == STACKED_OPERATION:
            return self._block(packet, "STACKED_MODBUS_FRAMES")

        if self._response_matches_authorized_request(packet):
            decision = {
                "action": "ALLOW",
                "rule": "Authorized PLC Response",
                "reason": "Response matches an authorized request"
            }

            self.logger.log_decision(packet,decision)

            request_key=(
                packet.destination_ip,
                packet.source_ip,
                packet.destination_port,
                packet.source_port,
                packet.transaction_id
            )

            self.authorized_requests.pop(request_key, None)
            return decision

        if self._is_unsolicited_response(packet):
            return self._block(packet, "UNSOLICITED_PLC_RESPONSE")

        for rule in self.rules:
            if rule.matches(packet):
                if (
                    packet.direction == "SCADA_TO_PLC"
                    and self._rate_limit_exceeded(packet)
                ):
                    return self._block(packet, "RATE_LIMIT_EXCEEDED")

                decision = {
                    "action": "ALLOW",
                    "rule": rule.name,
                    "reason": f"Packet matched rule: {rule.name}"
                }

                if (
                    packet.direction == "SCADA_TO_PLC"
                    and packet.transaction_id is not None
                    and packet.function_code is not None
                ):
                    self.authorized_requests[self._request_key(packet)]= {
                        "function_code": packet.function_code,
                        "created_at": packet.timestamp
                    }
                self.logger.log_decision(packet, decision)
                return decision

        if self.rules:
            reason = self.rules[0].get_failure_reason(packet)
        else:
            reason = "NO_RULES_CONFIGURED"

        decision = {
            "action": self.default_action,
            "rule": None,
            "reason": reason
        }

        self.logger.log_decision(packet, decision)
        return decision
