#!/usr/bin/env python3
"""Reference-model tests for PBTA PolicyV1 semantics (no MP-SPDZ required)."""

from __future__ import annotations

import unittest

MAX_PARTIES = 16
MAX_CAPACITY = 1_000_000_000
MAX_RISK = 10_000


def evaluate_policy(parties: list[dict[str, int]], requested: int, max_risk: int) -> int:
    if not 2 <= len(parties) <= MAX_PARTIES:
        raise ValueError("party count out of range")
    if not 1 <= requested <= len(parties) * MAX_CAPACITY:
        raise ValueError("requested amount out of range")
    if not 0 <= max_risk <= len(parties) * MAX_RISK:
        raise ValueError("risk limit out of range")

    total_capacity = 0
    total_risk = 0
    all_compliant = True
    all_valid = True
    for row in parties:
        capacity = row["capacity"]
        compliant = row["compliant"]
        risk = row["risk"]
        capacity_ok = type(capacity) is int and 0 <= capacity <= MAX_CAPACITY
        compliance_ok = type(compliant) is int and compliant in (0, 1)
        risk_ok = type(risk) is int and 0 <= risk <= MAX_RISK
        all_valid &= capacity_ok and compliance_ok and risk_ok
        all_compliant &= compliance_ok and compliant == 1
        total_capacity += capacity if capacity_ok else 0
        total_risk += risk if risk_ok else 0

    return int(
        all_valid
        and all_compliant
        and total_capacity >= requested
        and total_risk <= max_risk
    )


def parties(capacities, flags=None, risks=None):
    flags = flags or [1] * len(capacities)
    risks = risks or [10] * len(capacities)
    return [
        {"capacity": c, "compliant": f, "risk": r}
        for c, f, r in zip(capacities, flags, risks)
    ]


class PolicyV1Tests(unittest.TestCase):
    def test_accepts_valid_inputs_at_risk_boundary(self):
        self.assertEqual(evaluate_policy(parties([500, 400, 300]), 1_000, 30), 1)

    def test_rejects_insufficient_capacity(self):
        self.assertEqual(evaluate_policy(parties([500, 400, 300]), 1_201, 30), 0)

    def test_rejects_one_non_compliant_party(self):
        self.assertEqual(evaluate_policy(parties([500, 400, 300], [1, 0, 1]), 1_000, 30), 0)

    def test_rejects_risk_over_limit(self):
        self.assertEqual(evaluate_policy(parties([500, 400, 300], risks=[10, 10, 11]), 1_000, 30), 0)

    def test_rejects_negative_capacity(self):
        self.assertEqual(evaluate_policy(parties([-1, 500]), 100, 20), 0)

    def test_rejects_capacity_over_policy_bound(self):
        self.assertEqual(evaluate_policy(parties([1_000_000_001, 1]), 100, 20), 0)

    def test_rejects_non_boolean_compliance(self):
        self.assertEqual(evaluate_policy(parties([500, 500], [1, 2]), 100, 20), 0)

    def test_rejects_negative_or_oversized_risk(self):
        self.assertEqual(evaluate_policy(parties([500, 500], risks=[-1, 1]), 100, 20), 0)
        self.assertEqual(evaluate_policy(parties([500, 500], risks=[10_001, 1]), 100, 20), 0)

    def test_exact_capacity_boundary_is_accepted(self):
        self.assertEqual(evaluate_policy(parties([500, 500], risks=[0, 0]), 1_000, 0), 1)

    def test_public_parameter_bounds_are_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_policy(parties([1, 1]), 0, 1)
        with self.assertRaises(ValueError):
            evaluate_policy(parties([1, 1]), 1, 20_001)

    def test_party_count_bounds_are_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_policy([{"capacity": 1, "compliant": 1, "risk": 1}], 1, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
