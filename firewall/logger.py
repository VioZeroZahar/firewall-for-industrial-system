from datetime import datetime
from pathlib import Path

class FirewallLogger:
    # enabled=False turns logging off (used for large offline evaluations,
    # where writing one log line per message would be slow and huge).
    def __init__(self, log_file: str = "logs/firewall.log", enabled: bool = True):
        self.enabled = enabled
        self.log_file = Path(log_file)

        if self.enabled:
            self.log_file.parent.mkdir(parents=True, exist_ok=True)

    def log_decision(self, packet, decision):
        if not self.enabled:
            return

        timestamp = datetime.now().isoformat()

        log_entry = (
            f"{timestamp} | "
            f"{decision['action']} | "
            f"{packet.source_ip}:{packet.source_port} -> "
            f"{packet.destination_ip}:{packet.destination_port} | "
            f"{packet.protocol} | "
            f"{packet.operation} | "
            f"{decision['reason']}"
        )

        with self.log_file.open("a", encoding="utf-8") as file:
            file.write(log_entry + chr(10))

