"""Independent Python checks for the PBTA-in-v1 encoding vector."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path


VECTOR_PATH = Path(__file__).resolve().parents[2] / "spec" / "vectors" / "PBTA-in-v1.json"


def decode_hex(value: str) -> bytes:
    if not value.startswith("0x"):
        raise ValueError("expected 0x-prefixed hexadecimal value")
    return bytes.fromhex(value[2:])


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(context: bytes, party: dict[str, object]) -> bytes:
    return sha256(
        b"PBTA-in-v1/leaf"
        + context
        + int(party["party_index"]).to_bytes(2, "big")
        + int(party["capacity"]).to_bytes(8, "big")
        + int(party["compliant"]).to_bytes(1, "big")
        + int(party["risk"]).to_bytes(8, "big")
        + decode_hex(str(party["salt"]))
    )


def padding_leaf(context: bytes, index: int) -> bytes:
    return sha256(b"PBTA-in-v1/pad" + context + index.to_bytes(2, "big"))


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"PBTA-in-v1/node" + left + right)


def build_root(context: bytes, leaves: list[bytes]) -> tuple[bytes, list[bytes]]:
    if not 2 <= len(leaves) <= 16:
        raise ValueError("party count must be between 2 and 16")
    level = list(leaves)
    width = 1 << (len(level) - 1).bit_length()
    for index in range(len(level), width):
        level.append(padding_leaf(context, index))
    level_one: list[bytes] = []
    while len(level) > 1:
        next_level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        if not level_one:
            level_one = next_level.copy()
        level = next_level
    tree_root = level[0]
    wrapped = sha256(
        b"PBTA-in-v1/root" + context + len(leaves).to_bytes(2, "big") + tree_root
    )
    return wrapped, level_one


class PBTAInputCommitmentVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
        cls.context = decode_hex(cls.vector["precommit_context"])

    def test_party_leaf_hashes_match_vector(self) -> None:
        for party in self.vector["parties"]:
            with self.subTest(party_index=party["party_index"]):
                self.assertEqual(leaf_hash(self.context, party).hex(), party["leaf_hash"][2:])

    def test_padding_leaf_matches_vector(self) -> None:
        item = self.vector["padding_leaves"][0]
        self.assertEqual(
            padding_leaf(self.context, item["party_index"]).hex(), item["leaf_hash"][2:]
        )

    def test_internal_nodes_tree_root_and_final_root_match(self) -> None:
        leaves = [leaf_hash(self.context, party) for party in self.vector["parties"]]
        root, level_one = build_root(self.context, leaves)
        self.assertEqual([item.hex() for item in level_one], [
            self.vector["internal_nodes"][0]["hash"][2:],
            self.vector["internal_nodes"][1]["hash"][2:],
        ])
        self.assertEqual(root.hex(), self.vector["input_commitment_root"][2:])

    def test_changed_input_salt_and_party_position_change_leaf(self) -> None:
        original = self.vector["parties"][0]
        changed_capacity = dict(original, capacity=original["capacity"] + 1)
        changed_salt = dict(original, salt="0x" + "aa" * 32)
        changed_index = dict(original, party_index=1)
        base = leaf_hash(self.context, original)
        self.assertNotEqual(base, leaf_hash(self.context, changed_capacity))
        self.assertNotEqual(base, leaf_hash(self.context, changed_salt))
        self.assertNotEqual(base, leaf_hash(self.context, changed_index))

    def test_tree_is_positional(self) -> None:
        leaves = [leaf_hash(self.context, party) for party in self.vector["parties"]]
        forward, _ = build_root(self.context, leaves)
        reversed_root, _ = build_root(self.context, list(reversed(leaves)))
        self.assertNotEqual(forward, reversed_root)

    def test_party_count_is_in_root(self) -> None:
        leaves = [leaf_hash(self.context, party) for party in self.vector["parties"]]
        root, _ = build_root(self.context, leaves)
        # Two real leaves with the same prefix still cannot share the three-party root.
        two_party_root, _ = build_root(self.context, leaves[:2])
        self.assertNotEqual(root, two_party_root)


if __name__ == "__main__":
    unittest.main()
