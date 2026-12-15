"""Application-specific, 16-slot directory for a fixed ten-service roster."""

import hashlib
import secrets


def leaf(slot, salt, row, encode):
    preimage = b"scion-gateway-inventory-leaf/v1\0" + bytes([slot]) + bytes.fromhex(salt) + encode(row)
    return hashlib.sha256(b"\x00" + preimage).digest()


def branch(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def issue_tree(rows, encode):
    if len(rows) != 10:
        raise ValueError("expected the complete ten-slot inventory")
    salts = [secrets.token_hex(32) for _ in rows]
    leaves = [leaf(i, salts[i], row, encode) for i, row in enumerate(rows)]
    # The six padding slots cannot be supplied as a member opening.
    leaves.extend(hashlib.sha256(b"\x00empty/1\0" + bytes([i])).digest() for i in range(10, 16))
    tree = [leaves]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([branch(level[i], level[i + 1]) for i in range(0, len(level), 2)])
    openings = []
    for slot, row in enumerate(rows):
        i = slot
        siblings = []
        for level in tree[:-1]:
            siblings.append(level[i ^ 1].hex())
            i //= 2
        openings.append({"slot": slot, "salt": salts[slot], "row": row, "siblings": siblings})
    return tree[-1][0].hex(), openings


def root_from(slot, salt, row, siblings, encode):
    node = leaf(slot, salt, row, encode)
    for sibling in siblings:
        peer = bytes.fromhex(sibling)
        node = branch(peer, node) if slot % 2 else branch(node, peer)
        slot //= 2
    return node.hex()
