from datetime import datetime, timedelta

from evaluation.ground_truth import (
    ATTACKER_IP,
    COMPROMISED_SCADA_IP,
    MARGIN,
    AttackWindows,
    label_message,
    merge_events,
    parse_log_time,
)
from firewall.packet import Packet

IED = "185.175.0.4"
HMI = "185.175.0.2"
T0 = datetime(2023, 3, 15, 12, 0, 0)

def make_packet(source_ip, destination_ip, when, direction="SCADA_TO_PLC"):
    return Packet(
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="MODBUS",
        source_port=40000,
        destination_port=502,
        operation="READ",
        direction=direction,
        timestamp=when,
        function_code=3,
        transaction_id=1,
    )

def write_log(path, rows, header="Timestamp,TargetIP,Attack,TransactionID"):
    path.write_text(chr(10).join([header] + rows) + chr(10), encoding="utf-8")

# --- reading the logs ---

def test_events_close_in_time_are_joined_into_one_interval():
    times = [T0, T0 + timedelta(seconds=1), T0 + timedelta(seconds=3), T0 + timedelta(minutes=5)]

    intervals = merge_events(times)

    assert len(intervals) == 2
    assert intervals[0] == (T0 - MARGIN, T0 + timedelta(seconds=3) + MARGIN)

def test_timestamps_with_one_to_three_fraction_digits_are_parsed():
    assert parse_log_time("2023-03-24 00:02:42.164") == datetime(2023, 3, 24, 0, 2, 42, 164000)
    assert parse_log_time("2023-03-29 00:14:29.41") == datetime(2023, 3, 29, 0, 14, 29, 410000)
    assert parse_log_time("2023-03-29 00:14:29") == datetime(2023, 3, 29, 0, 14, 29)

def test_invalid_timestamp_and_missing_target_rows_are_skipped_and_counted(tmp_path):
    log = tmp_path / "attack.csv"
    write_log(log, [
        "2023-03-15 12:00:00.500," + IED + ",Query Flooding,0",
        "07:40.5," + IED + ",Recon. Range: 2000,0",
        "2023-03-15 12:00:01.000,,Recon,0",
    ])

    windows = AttackWindows.from_logs([log])

    assert windows.event_count == 1
    assert windows.skipped_rows == 2

def test_message_is_inside_the_window_only_for_the_logged_target(tmp_path):
    log = tmp_path / "attack.csv"
    write_log(log, [
        "2023-03-15 12:00:00.500," + IED + ",Query Flooding,0",
        "2023-03-15 12:00:00.520," + IED + ",Query flooding. Complete,1048575",
    ])

    windows = AttackWindows.from_logs([log])

    assert windows.contains(IED, datetime(2023, 3, 15, 12, 0, 0, 300000))
    assert not windows.contains(IED, datetime(2023, 3, 15, 12, 0, 10))
    assert not windows.contains("185.175.0.5", datetime(2023, 3, 15, 12, 0, 0, 500000))

def test_log_time_offset_is_converted_to_utc(tmp_path):
    # Log written 4 hours ahead of UTC: 16:12:27 in the log is 12:12:27 UTC.
    log = tmp_path / "attack.csv"
    write_log(log, ["2023-03-12 16:12:27.761," + IED + ",Brute force,5"])

    windows = AttackWindows.from_logs([log], utc_offset_hours=4)

    assert windows.contains(IED, datetime(2023, 3, 12, 12, 12, 27))
    assert not windows.contains(IED, datetime(2023, 3, 12, 16, 12, 27))

# --- labeling ---

def windows_around_t0():
    return AttackWindows({IED: [(T0 - timedelta(seconds=1), T0 + timedelta(seconds=1))]})

def test_every_message_of_a_benign_capture_is_benign():
    packet = make_packet("185.175.0.3", IED, T0)

    assert label_message(packet, None, None) == "benign"

def test_external_traffic_of_the_attacker_is_attack():
    request = make_packet(ATTACKER_IP, IED, T0)
    response = make_packet(IED, ATTACKER_IP, T0, direction="PLC_TO_SCADA")
    normal = make_packet("185.175.0.3", IED, T0)

    assert label_message(request, "external", None) == "attack"
    assert label_message(response, "external", None) == "attack"
    assert label_message(normal, "external", None) == "benign"

def test_compromised_scada_traffic_inside_the_window_is_attack():
    request = make_packet(COMPROMISED_SCADA_IP, IED, T0)
    response = make_packet(IED, COMPROMISED_SCADA_IP, T0, direction="PLC_TO_SCADA")

    assert label_message(request, "compromised-scada", windows_around_t0()) == "attack"
    assert label_message(response, "compromised-scada", windows_around_t0()) == "attack"

def test_compromised_scada_traffic_outside_the_window_or_to_another_target_is_benign():
    late = make_packet(COMPROMISED_SCADA_IP, IED, T0 + timedelta(minutes=1))
    other_target = make_packet(COMPROMISED_SCADA_IP, "185.175.0.5", T0)
    other_host = make_packet(HMI, IED, T0)

    assert label_message(late, "compromised-scada", windows_around_t0()) == "benign"
    assert label_message(other_target, "compromised-scada", windows_around_t0()) == "benign"
    assert label_message(other_host, "compromised-scada", windows_around_t0()) == "benign"

def test_compromised_ied_labels_only_responses_to_the_target():
    windows = AttackWindows({HMI: [(T0 - timedelta(seconds=1), T0 + timedelta(seconds=1))]})
    response = make_packet(IED, HMI, T0, direction="PLC_TO_SCADA")
    request = make_packet(HMI, IED, T0)
    late_response = make_packet(IED, HMI, T0 + timedelta(minutes=1), direction="PLC_TO_SCADA")

    assert label_message(response, "compromised-ied", windows) == "attack"
    assert label_message(request, "compromised-ied", windows) == "benign"
    assert label_message(late_response, "compromised-ied", windows) == "benign"

def test_message_cannot_be_labeled_without_logs():
    packet = make_packet(COMPROMISED_SCADA_IP, IED, T0)

    assert label_message(packet, "compromised-scada", None) is None
