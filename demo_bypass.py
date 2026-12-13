"""Show how the firewall reacts to simulated attacks that try to get past its rules.

Usage:
    python demo_bypass.py
"""

from simulator.bypass_scenarios import ATTACK, CONTROL, LIMITATION, run_all

KIND_LABELS = {CONTROL: "normal", ATTACK: "attack", LIMITATION: "cannot stop"}

def main():
    results = run_all()

    print(f"{'Scenario':<56}{'Type':<13}{'Result':<28}Why")
    print("-" * 140)

    for result in results:
        scenario = result["scenario"]
        reasons = ", ".join(
            f"{reason} x{count}" for reason, count in result["reasons"].items()
        )
        why = reasons or scenario.note or "-"

        print(
            f"{scenario.name:<56}{KIND_LABELS[scenario.kind]:<13}"
            f"{result['verdict']:<28}{why}"
        )

    as_expected = sum(1 for result in results if result["as_expected"])

    print()
    print(f"{as_expected} of {len(results)} scenarios behave as designed.")
    print("normal = must be allowed, attack = must be stopped,")
    print("cannot stop = looks like normal traffic, so this firewall cannot tell the difference.")

if __name__ == "__main__":
    main()
