"""Approximate per-message ground truth for the CIC Modbus 2023 dataset.

The dataset has no label for each packet. It has attack logs: one row per attack
operation with a timestamp and the target IP. A message is labeled like this:

- benign captures: every message is benign.
- external: a message is an attack if the attacker (185.175.0.7) is its source or
  destination. The IP of the attacker is known, so no log is needed.
- compromised-scada: a message between the compromised SCADA HMI (185.175.0.3) and
  a target IP is an attack if it happens inside an attack interval of that target.
- compromised-ied: a PLC response sent to the target IP (the HMI) is an attack if
  it happens inside an attack interval. Labels are less reliable here, because the
  logs do not say which IED is compromised and some attacks (replay, delay, false
  data) are single events without a duration.

Attack intervals are built from the log timestamps: rows closer than MERGE_GAP are
joined into one interval, extended by MARGIN on both sides. Labels are an
approximation: normal traffic that happens inside an attack interval is labeled
as attack.
"""

import csv
from bisect import bisect_right
from datetime import datetime, timedelta

ATTACKER_IP = "185.175.0.7"
COMPROMISED_SCADA_IP = "185.175.0.3"
MERGE_GAP = timedelta(seconds=5)
MARGIN = timedelta(seconds=1)

def parse_log_time(text):
    """Parse a log timestamp. Returns None when the value is not a valid date and time."""
    for time_format in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text.strip(), time_format)
        except ValueError:
            continue

    return None

def merge_events(times):
    """Join sorted event times into (start, end) intervals, with a margin on both sides."""
    intervals = []

    for moment in times:
        if intervals and moment - intervals[-1][1] <= MERGE_GAP:
            intervals[-1][1] = moment
        else:
            intervals.append([moment, moment])

    return [(start - MARGIN, end + MARGIN) for start, end in intervals]

class AttackWindows:
    """Attack time intervals for each target IP."""

    def __init__(self, intervals_by_target, event_count=0, skipped_rows=0):
        self.intervals_by_target = intervals_by_target
        self.event_count = event_count
        self.skipped_rows = skipped_rows
        self._starts = {
            ip: [start for start, _ in intervals]
            for ip, intervals in intervals_by_target.items()
        }

    @property
    def interval_count(self):
        return sum(len(intervals) for intervals in self.intervals_by_target.values())

    @classmethod
    def from_logs(cls, log_files, utc_offset_hours=0.0):
        """Read attack log CSV files (Timestamp, TargetIP, ...).

        The log timestamps are expected to be UTC + utc_offset_hours. Rows with an
        invalid timestamp or without a target IP are skipped and counted.
        """
        shift = timedelta(hours=utc_offset_hours)
        events = {}
        event_count = 0
        skipped_rows = 0

        for path in log_files:
            with open(path, newline="", encoding="utf-8-sig", errors="replace") as log_file:
                for row in csv.DictReader(log_file):
                    moment = parse_log_time(row.get("Timestamp") or "")
                    target = (row.get("TargetIP") or "").strip()

                    if moment is None or not target:
                        skipped_rows += 1
                        continue

                    events.setdefault(target, []).append(moment - shift)
                    event_count += 1

        intervals = {ip: merge_events(sorted(times)) for ip, times in events.items()}

        return cls(intervals, event_count, skipped_rows)

    def contains(self, target_ip, moment):
        """True if moment is inside an attack interval of target_ip."""
        intervals = self.intervals_by_target.get(target_ip)

        if not intervals:
            return False

        index = bisect_right(self._starts[target_ip], moment) - 1

        return index >= 0 and moment <= intervals[index][1]

def label_message(packet, scenario, windows):
    """Return "attack" or "benign" for one message, or None if it cannot be labeled.

    scenario is None for the benign captures, otherwise the attack folder name
    (external, compromised-scada, compromised-ied). windows are the attack
    intervals of that scenario (not needed for benign and external).
    """
    if scenario is None:
        return "benign"

    if scenario == "external":
        involved = ATTACKER_IP in (packet.source_ip, packet.destination_ip)
        return "attack" if involved else "benign"

    if windows is None:
        return None

    if scenario == "compromised-scada":
        if packet.source_ip == COMPROMISED_SCADA_IP:
            target = packet.destination_ip
        elif packet.destination_ip == COMPROMISED_SCADA_IP:
            target = packet.source_ip
        else:
            return "benign"

        return "attack" if windows.contains(target, packet.timestamp) else "benign"

    if scenario == "compromised-ied":
        is_response = packet.direction == "PLC_TO_SCADA"
        inside = windows.contains(packet.destination_ip, packet.timestamp)
        return "attack" if is_response and inside else "benign"

    return None
