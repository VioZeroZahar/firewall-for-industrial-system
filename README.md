# Industrial Network Firewall Simulator

A software firewall simulator for industrial networks that use Modbus TCP (SCADA). It inspects Modbus messages, applies security rules and decides ALLOW or BLOCK for each message. It is tested on simulated traffic and on the CIC Modbus 2023 dataset (PCAP captures). University project for industrial systems security.

## How it works

For every Modbus message the firewall applies these steps in order:

1. A malformed Modbus segment is blocked (`MALFORMED_MODBUS_FRAME`).
2. A PLC response that matches an earlier authorized request (same addresses, ports, transaction ID and function code, inside the timeout) is allowed. The request is then consumed.
3. A PLC response without a matching request is blocked (`UNSOLICITED_PLC_RESPONSE`).
4. A request is allowed if it matches an allow rule. The request is remembered so that its response can be authorized.
5. Anything else is blocked (default-deny policy).

The request timeout (30 seconds by default) is measured with the packet timestamps, so offline PCAP analysis behaves like live traffic.

### Rules for the dataset (`firewall/topology.py`)

| Role | Address |
|---|---|
| Secure SCADA HMI | 185.175.0.2 |
| Normal SCADA HMI | 185.175.0.3 |
| IED1A, IED1B, IED4C | 185.175.0.4, 185.175.0.5, 185.175.0.8 |

One allow rule: a SCADA HMI may send Modbus requests to an IED on port 502, direction SCADA to PLC, operations READ or WRITE, and only function codes 1 to 6 (read coils, discrete inputs, holding registers, input registers, write single coil, write single register). The BENIGN captures contain only these function codes. Roles come from the dataset README.

### Block reasons

`SOURCE_IP_NOT_ALLOWED`, `DESTINATION_IP_NOT_ALLOWED`, `PROTOCOL_NOT_ALLOWED`, `DESTINATION_PORT_NOT_ALLOWED`, `OPERATION_NOT_ALLOWED`, `FUNCTION_CODE_NOT_ALLOWED`, `DIRECTION_NOT_ALLOWED`, `UNSOLICITED_PLC_RESPONSE`, `MALFORMED_MODBUS_FRAME`, `NO_RULES_CONFIGURED`.

## Project structure

```text
firewall/
  packet.py        Modbus message model
  rules.py         allow rules (IP, protocol, port, operation, function code, direction)
  firewall.py      decision engine and request/response tracking
  topology.py      dataset roles and the rules built from them
  logger.py        decision log
simulator/
  pcap_reader.py   reads PCAP files, extracts Modbus messages
  traffic_generator.py, attack_simulator.py   synthetic scenarios
tests/             47 automated tests
evaluate_dataset.py   runs the firewall on the whole dataset
main.py, test_attacks.py, test_pcap.py   demo scripts
reports/           saved evaluation results
```

## Requirements and installation

Python 3.11, Scapy 2.8.0, pytest 9.1.1.

```bash
git clone https://github.com/VioZeroZahar/firewall-for-industrial-system.git
cd firewall-for-industrial-system
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Running

```bash
python main.py                  # one legitimate request and four simulated attacks
python test_attacks.py          # the attack scenarios with a summary
python test_pcap.py "<capture.pcap>"   # every message of one capture and its decision
python evaluate_dataset.py      # whole dataset (first 5000 packets per capture)
python evaluate_dataset.py --max-packets 0   # whole captures (slow)
python -m pytest tests -v       # automated tests
```

`main.py` and `test_attacks.py` use a small synthetic network (192.168.1.x) and their own read-only rule. They are independent of the dataset rules.

Each evaluation run is saved in `reports/runs/<date_time>/` (`dataset_evaluation.csv` and `summary.txt`), so earlier results are never overwritten.

## Dataset

[CIC Modbus Dataset 2023](https://www.unb.ca/cic/datasets/modbus-2023.html): PCAP captures from a simulated substation, 62 BENIGN and 108 ATTACK captures, plus CSV attack logs. It is not part of this repository. Put it in `dataset/Modbus Dataset/` (with `benign/` and `attack/` inside). The folder is ignored by Git.

## Evaluation results

Run of 2026-12-07, first 5000 packets of each capture, 170 captures, no errors.

| | Messages | ALLOW | BLOCK |
|---|---|---|---|
| BENIGN | 56,441 | 56,408 (99.94%) | 33 (0.06%) |
| ATTACK | 87,032 | 85,718 (98.49%) | 1,314 (1.51%) |

The first version of the evaluation blocked all 56,441 BENIGN messages, because its rule used addresses that do not exist in the dataset.

ATTACK, by scenario (messages / ALLOW / BLOCK):

| Scenario | Messages | ALLOW | BLOCK |
|---|---|---|---|
| external | 6,093 | 4,813 | 1,280 |
| compromised-scada | 49,225 | 49,199 | 26 |
| compromised-ied | 31,714 | 31,706 | 8 |

How to read this: the ATTACK folders also contain normal traffic, so the ALLOW share of ATTACK is not a miss rate and the BLOCK share is not a detection rate. All traffic of the external attacker (185.175.0.7) is blocked. Block reasons in ATTACK: `SOURCE_IP_NOT_ALLOWED` 1,279, `UNSOLICITED_PLC_RESPONSE` 33, `MALFORMED_MODBUS_FRAME` 2. In BENIGN there are 0 malformed segments and 0 segments with several Modbus messages, while ATTACK has 35 such segments.

## Known limitations

- Rules work on addresses, operations and function codes. A compromised SCADA that uses its own address and normal function codes is allowed (compromised-scada). There is no rate limiting yet.
- Compromised IED attacks happen in the responses (replay, delay, false data injection). The firewall only checks that a response matches a request, the function code and the timeout.
- No TCP stream reassembly. A Modbus message split over several TCP segments is blocked as malformed. No such case appeared in the BENIGN captures that were read.
- By default only the first 5000 packets of each capture are read.
- The attack logs are not used yet. There is no per-message ground truth, so there are no TP/FP/FN, precision or recall values yet.
- The 33 BENIGN responses blocked as unsolicited are not explained yet.
- Source addresses are trusted. A spoofed address of a legitimate SCADA is not detected.
- Offline analysis only. This is not a production firewall and does not filter live traffic.

## Planned work

Ground truth from the attack logs and evaluation metrics, rate limiting, a rule for several Modbus messages in one segment, attack scenarios that try to bypass the rules, charts.

## Disclaimer

Educational and research use.
