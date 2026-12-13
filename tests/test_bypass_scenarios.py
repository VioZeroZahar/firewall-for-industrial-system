import pytest

from simulator.bypass_scenarios import (
    ATTACK,
    CONTROL,
    LIMITATION,
    build_scenarios,
    run_all,
    run_scenario,
)

@pytest.mark.parametrize("scenario", build_scenarios(), ids=lambda scenario: scenario.name)
def test_firewall_decides_as_designed(scenario):
    result = run_scenario(scenario)

    assert result["actions"] == scenario.expected

    if scenario.reason:
        assert scenario.reason in result["reasons"]

def test_normal_messages_are_allowed():
    results = [r for r in run_all() if r["scenario"].kind == CONTROL]

    assert results
    assert all(r["verdict"] == "ALLOWED" for r in results)

def test_every_attack_is_at_least_partly_blocked():
    results = [r for r in run_all() if r["scenario"].kind == ATTACK]

    assert results
    assert all(r["verdict"] != "NOT BLOCKED" for r in results)

def test_known_limitations_are_not_blocked():
    # These attacks look like normal traffic. The test documents that they pass.
    results = [r for r in run_all() if r["scenario"].kind == LIMITATION]

    assert results
    assert all(r["verdict"] == "NOT BLOCKED" for r in results)
