# Industrial Network Firewall Simulator

A software firewall simulator for industrial networks that use Modbus TCP (SCADA). It inspects Modbus messages, applies security rules and decides ALLOW or BLOCK for each message. It is tested on simulated traffic and on the CIC Modbus 2023 dataset (PCAP captures and attack logs). University project for industrial systems security.

## How it works

For every Modbus message the firewall applies these steps in order:

1. A segment that is not made only of complete, valid Modbus frames is blocked (`MALFORMED_MODBUS_FRAME`).
2. A segment with more Modbus messages than the limit (1 for the dataset rules) is blocked (`STACKED_MODBUS_FRAMES`).
3. A PLC response that matches an earlier authorized request (same addresses, ports, transaction ID and function code, inside the timeout) is allowed. The request is then consumed.
4. A PLC response without a matching request is blocked (`UNSOLICITED_PLC_RESPONSE`).
5. A request is allowed if it matches an allow rule and does not pass the rate limits. The request is remembered so that its response can be authorized.
6. Anything else is blocked (default-deny policy).

Times are measured with the packet timestamps (capture time, UTC), so offline PCAP analysis behaves like live traffic.

### Rules for the dataset (`firewall/topology.py`)

| Role | Address |
|---|---|
| Secure SCADA HMI | 185.175.0.2 |
| Normal SCADA HMI | 185.175.0.3 |
| IED1A, IED1B, IED4C | 185.175.0.4, 185.175.0.5, 185.175.0.8 |

One allow rule: a SCADA HMI may send Modbus requests to an IED on port 502, direction SCADA to PLC, operations READ or WRITE, and only function codes 1 to 6. Roles come from the dataset README. The BENIGN captures contain only these function codes.

Thresholds, chosen from measurements in the BENIGN captures (`calibrate_rates.py`):

| Setting | Value | Measurement behind it |
|---|---|---|
| WRITE requests per second (one source and destination) | 2 | BENIGN never exceeds 1 per second |
| Requests per second (one source and destination) | 100 | BENIGN reaches 44 per second at most |
| Response timeout | 60 s | The slowest BENIGN response took 47.2 s |
| Modbus messages per TCP segment | 1 | No BENIGN segment has more than one |

Rate limits use a sliding window of one second. Blocked requests are still counted, so a flood stays blocked until it stops. All values can be changed from the command line of `evaluate_dataset.py`.

### Block reasons

`SOURCE_IP_NOT_ALLOWED`, `DESTINATION_IP_NOT_ALLOWED`, `PROTOCOL_NOT_ALLOWED`, `DESTINATION_PORT_NOT_ALLOWED`, `OPERATION_NOT_ALLOWED`, `FUNCTION_CODE_NOT_ALLOWED`, `DIRECTION_NOT_ALLOWED`, `RATE_LIMIT_EXCEEDED`, `UNSOLICITED_PLC_RESPONSE`, `MALFORMED_MODBUS_FRAME`, `STACKED_MODBUS_FRAMES`, `NO_RULES_CONFIGURED`.

## Project structure

```text
firewall/
  packet.py        Modbus message model
  rules.py         allow rules (IP, protocol, port, operation, function code, direction)
  firewall.py      decision engine, request/response tracking, rate limits
  topology.py      dataset roles, rules and thresholds
  logger.py        decision log
simulator/
  pcap_reader.py   reads PCAP files, extracts Modbus messages
  traffic_generator.py, attack_simulator.py   synthetic scenarios
  bypass_scenarios.py   attacks that try to get past the rules
evaluation/
  ground_truth.py  approximate per-message labels from the attack logs
  metrics.py       TP, FP, FN, TN, precision, recall, F1, accuracy
tests/             automated tests
evaluate_dataset.py   runs the firewall on the whole dataset and computes metrics
check_alignment.py    estimates the time offset between attack logs and captures
calibrate_rates.py    measures rates and delays to choose the thresholds
inspect_pcap.py       shows every message of one capture and its decision
main.py, demo_attacks.py   demo with simulated traffic
demo_bypass.py        shows how the firewall reacts to bypass attempts
plot_results.py       charts that compare evaluation runs
reports/              saved evaluation runs (runs/) and charts (charts/)
```

## Requirements and installation

Python 3.11, Scapy 2.8.0, pytest 9.1.1. The charts need matplotlib (used only by `plot_results.py`).

```bash
git clone https://github.com/VioZeroZahar/firewall-for-industrial-system.git
cd firewall-for-industrial-system
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Running

```bash
python -m pytest tests -v                  # automated tests
python main.py                             # one legitimate request and four simulated attacks
python demo_attacks.py                     # the same attacks with a summary
python demo_bypass.py                      # attacks that try to bypass the rules
python inspect_pcap.py "<capture.pcap>"    # every message of one capture and its decision
python evaluate_dataset.py                 # whole dataset, first 5000 packets of each capture
python evaluate_dataset.py --max-packets 0 # whole captures (slow)
python check_alignment.py                  # time offset between attack logs and captures
python calibrate_rates.py                  # rates and delays used to choose thresholds
python plot_results.py reports/runs/<before> reports/runs/<after>   # charts
```

`main.py` and `demo_attacks.py` use a small synthetic network (192.168.1.x) and their own read-only rule. They are independent of the dataset rules.

`evaluate_dataset.py` accepts `--request-timeout`, `--max-requests-per-second`, `--max-writes-per-second`, `--max-messages-per-segment` (0 switches a limit off) and `--log-utc-offset-hours`. Every run is saved in its own folder, `reports/runs/<date_time>/`, with `dataset_evaluation.csv` (one row per capture) and `summary.txt`, so earlier results are never overwritten and runs can be compared.

## Dataset

[CIC Modbus Dataset 2023](https://www.unb.ca/cic/datasets/modbus-2023.html): PCAP captures from a simulated substation (62 BENIGN and 108 ATTACK captures) and CSV attack logs. It is not part of this repository. Put it in `dataset/Modbus Dataset/` (with `benign/` and `attack/` inside). The folder is ignored by Git.

The attack logs say when each attack operation started and which IP was the target. They are used to label messages (see Evaluation).

## Evaluation

The dataset has no label for each packet, so labels are approximate (`evaluation/ground_truth.py`):

- BENIGN captures: every message is benign.
- external: a message is an attack if the attacker (185.175.0.7) is its source or destination.
- compromised-scada: a message between the compromised SCADA HMI (185.175.0.3) and a target IP is an attack if it falls inside an attack interval of that target in the logs.
- compromised-ied: a response to the target is an attack if it falls inside an attack interval. These labels are less reliable (the logs do not say which IED is compromised), so this scenario is reported separately and is not part of the overall metrics.

Positive = attack. A BLOCK decision is a positive prediction. The log timestamps were compared with the captures using `check_alignment.py`. The best match is at UTC (offset 0), with a clear peak over the other offsets.

### Results

Runs of 2026-12-13, first 5000 packets of each capture, 170 captures, no errors. "Before" has no rate limits, no stacked-frame rule and a 30 second response timeout. "After" uses the thresholds above.

| | Before | After |
|---|---|---|
| BENIGN messages allowed | 56,408 of 56,441 (99.94%) | 56,416 of 56,441 (99.96%) |
| BENIGN messages blocked (FP) | 33 | 25 |
| OVERALL recall | 18.84% | 91.00% |
| OVERALL precision | 96.71% | 99.27% |
| OVERALL F1 | 31.53% | 94.96% |
| OVERALL accuracy | 94.97% | 99.43% |

By scenario:

| Scenario | TP | FN | FP | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| external, before | 1,280 | 0 | 0 | 4,813 | 100% | 100% | 100% |
| external, after | 1,258 | 0 | 0 | 4,813 | 100% | 100% | 100% |
| compromised-scada, before | 15 | 5,580 | 11 | 43,619 | 57.69% | 0.27% | 0.53% |
| compromised-scada, after | 4,748 | 594 | 19 | 43,595 | 99.60% | 88.88% | 93.94% |
| compromised-ied, after (labels less reliable) | 1 | 34 | 7 | 31,672 | 12.50% | 2.86% | 4.65% |

OVERALL means BENIGN + external + compromised-scada. Before the first evaluation fix, the firewall blocked all 56,441 BENIGN messages, because its rule used addresses that do not exist in the dataset.

How to read this:

- The external attacker is stopped completely, with no normal traffic blocked.
- A SCADA that is compromised and uses its own address and normal function codes cannot be recognized by address rules. The rate limits and the stacked-frame rule are what raised its recall from 0.27% to 88.88%.
- Part of the true positives of compromised-scada are IED responses that were blocked as unsolicited because their requests had already been blocked (`UNSOLICITED_PLC_RESPONSE` rose from 33 to 1,893). Request-only metrics are planned.
- The thresholds were chosen from the BENIGN captures, so the BENIGN false positives show that the rules do not break this traffic. They do not prove that the rules generalize.
- Message counts differ slightly between the runs, because a stacked segment now counts as one blocked message.
- The 25 remaining BENIGN blocks are responses whose request is not in the same capture file: 19 of them are the first or second message of a file, which fits captures that are cut into 100 MB files.

### Charts

`plot_results.py` reads the `dataset_evaluation.csv` of two or more runs and draws `reports/charts/compare_metrics.png` (precision, recall and F1 per scenario) and `reports/charts/block_reasons.png` (why ATTACK messages were blocked). Compare runs made with the same `--max-packets`, so that only the firewall changes.

![Metrics before and after](reports/charts/compare_metrics.png)

Blue is the firewall before the rate limits and the stacked-frame rule, orange is after. The external attacker stays at 100%. For compromised-scada, recall goes from 0.3% to 88.9%. Labels are approximate.

![Why messages were blocked](reports/charts/block_reasons.png)

Block reasons in the ATTACK captures after the changes. Most of the 1,893 unsolicited responses are IED responses to requests that had already been blocked, so that bar is partly a consequence of the rate limit.

## Attacks that try to bypass the rules

`python demo_bypass.py` sends synthetic Modbus messages through the dataset firewall and shows the decision. "Normal" messages must be allowed, "attack" messages must be stopped, and "cannot stop" are attacks that look like normal traffic, which this kind of firewall cannot tell apart.

| Scenario | Type | Result | Reason |
|---|---|---|---|
| Normal read by the SCADA | normal | ALLOWED | - |
| Normal write of one coil by the SCADA | normal | ALLOWED | - |
| Normal read and its response | normal | ALLOWED | - |
| Write from an unknown host (185.175.0.7) | attack | BLOCKED | SOURCE_IP_NOT_ALLOWED |
| Write of multiple registers (function code 16) | attack | BLOCKED | FUNCTION_CODE_NOT_ALLOWED |
| Read/write of multiple registers (function code 23) | attack | BLOCKED | OPERATION_NOT_ALLOWED |
| Diagnostics request (function code 8) | attack | BLOCKED | OPERATION_NOT_ALLOWED |
| Malformed frame (wrong length or protocol ID) | attack | BLOCKED | MALFORMED_MODBUS_FRAME |
| Several requests stacked in one segment | attack | BLOCKED | STACKED_MODBUS_FRAMES |
| Flood of 10 writes from the SCADA address | attack | PARTLY BLOCKED (8 of 10) | RATE_LIMIT_EXCEEDED |
| Flood of 150 reads from the SCADA address | attack | PARTLY BLOCKED (50 of 150) | RATE_LIMIT_EXCEEDED |
| Replay of a response that was already delivered | attack | BLOCKED | UNSOLICITED_PLC_RESPONSE |
| Response with a guessed transaction ID | attack | BLOCKED | UNSOLICITED_PLC_RESPONSE |
| Response from a different IED | attack | BLOCKED | UNSOLICITED_PLC_RESPONSE |
| Response delayed by 90 seconds | attack | BLOCKED | UNSOLICITED_PLC_RESPONSE |
| Spoofed SCADA address, normal read at a normal rate | cannot stop | NOT BLOCKED | looks exactly like a normal read |
| Falsified values inside a matching response | cannot stop | NOT BLOCKED | register values are not inspected |

A flood is stopped only after it passes the rate limit: the first 2 writes (or 100 reads) in a second still go through.

## Tests

102 automated tests (`python -m pytest tests -v`):

| File | Tests | Covers |
|---|---|---|
| `test_firewall.py` | 9 | Original tests on a small synthetic network |
| `test_topology_rules.py` | 17 | Dataset rules: both SCADA HMIs, IEDs, writes, responses, unknown sources |
| `test_firewall_hardening.py` | 14 | Malformed frames, function code whitelist, capture-time timeout |
| `test_pcap_reader.py` | 9 | PCAP files built in the tests: legitimate traffic, attacker, malformed and stacked segments |
| `test_rate_limits.py` | 12 | Request and WRITE rate limits, floods, stacked segments |
| `test_ground_truth.py` | 11 | Attack log reading and message labels |
| `test_metrics.py` | 5 | Metric formulas |
| `test_bypass_scenarios.py` | 20 | The bypass attempts and the normal messages of the demo |
| `test_plot_results.py` | 5 | Reading runs and computing the numbers used by the charts |

## Known limitations

- Rules work on addresses, operations, function codes and rates. A compromised host that stays under the rate limits and uses normal function codes is allowed (594 attack-labeled messages of compromised-scada are still allowed).
- Attacks of the compromised-ied scenario happen in the responses (replay, delay, false data injection). The firewall only checks that a response matches a request, its function code and the timeout.
- No TCP stream reassembly. A Modbus message split over several TCP segments is blocked as malformed. No such case appeared in the BENIGN captures that were read.
- Labels are approximate. Normal traffic inside an attack interval counts as attack, and 8,306 log rows with invalid timestamps were skipped.
- By default only the first 5000 packets of each capture are read.
- Source addresses are trusted. A spoofed address of a legitimate SCADA is not detected.
- Offline analysis only. This is not a production firewall and does not filter live traffic.

## Planned work

Request-only metrics, and a full run over the whole captures.

## Disclaimer

Educational and research use.
