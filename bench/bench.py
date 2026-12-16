"""Science-backed benchmark runner for Python traffic-guard."""

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from traffic_guard import TrafficGuard, BotGate


WARMUP_CALLS = 50
TIMING_PASSES = 40


def run_benchmark():
    dataset_path = Path(__file__).parent / "dataset.json"
    with open(dataset_path, "r", encoding="utf-8") as f:
        dataset = json.load(f)

    gate = BotGate(policy="balanced", allow_good_bots=True)

    correct_category = 0
    correct_action = 0
    attack_count = 0
    attack_blocked = 0
    human_count = 0
    human_allowed = 0
    good_bot_count = 0
    good_bot_allowed = 0

    # Evaluate accuracy once across the 25 canonical scenarios
    for item in dataset:
        decision = gate.inspect_sync(item)
        expected = item["ground_truth"]
        if decision.category == expected["category"]:
            correct_category += 1
        if decision.action == expected["action"] or (expected["action"] == "block" and decision.should_block):
            correct_action += 1

        if expected["category"] == "attack":
            attack_count += 1
            if decision.should_block:
                attack_blocked += 1

        if expected["category"] == "human":
            human_count += 1
            if decision.action == "allow":
                human_allowed += 1

        if expected["category"] == "good_bot":
            good_bot_count += 1
            if decision.action == "allow":
                good_bot_allowed += 1

    # Warmup for steady-state timing
    for i in range(WARMUP_CALLS):
        gate.inspect_sync(dataset[i % len(dataset)])

    # Timed passes: 40 full passes over 25 scenarios = 1,000 timed evaluations
    latencies = []
    for _ in range(TIMING_PASSES):
        for item in dataset:
            t0 = time.perf_counter()
            gate.inspect_sync(item)
            t1 = time.perf_counter()
            latencies.append((t1 - t0) * 1_000_000)  # microseconds

    latencies.sort()
    mean_lat = statistics.mean(latencies)
    p95_lat = latencies[int(len(latencies) * 0.95)]

    print("--- Running Science-Backed Benchmark (Python) ---")
    print(f"Evaluating {len(dataset)} canonical scenarios in bench/dataset.json ({WARMUP_CALLS} warmup calls, {TIMING_PASSES} passes = {len(latencies)} timed evaluations)...\n")
    print("| Metric | In-Tree Zero-Dep Engine (Python) |")
    print("|---|---|")
    print(f"| Corpus | {len(dataset)} canonical scenarios ({len(latencies)} timed evals) |")
    print(f"| Category Classification | {(correct_category / len(dataset)) * 100:.1f}% |")
    print(f"| Action Accuracy | {(correct_action / len(dataset)) * 100:.1f}% |")
    print(f"| Attack Block Rate (Recall) | {(attack_blocked / attack_count) * 100:.1f}% |")
    print(f"| Human False Positive Rate | {((human_count - human_allowed) / human_count) * 100:.1f}% |")
    print(f"| Good Bot Passthrough Rate | {(good_bot_allowed / good_bot_count) * 100:.1f}% |")
    print(f"| Mean Latency | {mean_lat:.1f} µs ({mean_lat / 1000:.3f} ms) |")
    print(f"| p95 Latency | {p95_lat:.1f} µs |")
    print("| Offline / Zero-Dep | Yes (0 required dependencies) |")
    print("\nNote: TypeSafe System One (jev-latest) is an optional cloud escalation tier (`typesafe-sdk`) and is not measured in this offline local benchmark.")


if __name__ == "__main__":
    run_benchmark()
