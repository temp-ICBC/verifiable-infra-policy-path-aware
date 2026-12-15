"""Compare authentication hashes for ten selected leaves in one perfect tree.

This is a SHA-256 authenticated-data-structure experiment. It implements
RFC 9162's leaf and node hash encodings for power-of-two tree sizes. The
synthetic records are public. It does not implement PLANTS or a ZK circuit.
"""

from hashlib import sha256


def internal(left, right):
    return sha256(b"\x01" + left + right).digest()


def make_tree(size):
    leaves = [sha256(b"\x00" + i.to_bytes(4, "big")).digest() for i in range(size)]
    tree = [leaves]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([internal(level[i], level[i + 1]) for i in range(0, len(level), 2)])
    return tree


def open_batch(tree, indices):
    active = set(indices)
    proof = {}
    for level, nodes in enumerate(tree[:-1]):
        for i in active:
            sibling = i ^ 1
            if sibling not in active:
                proof[level, sibling] = nodes[sibling]
        active = {i // 2 for i in active}
    return proof


def reconstruct(leaves, proof, depth):
    active = leaves
    calls = 0
    for level in range(depth):
        parents = {}
        for parent in {i // 2 for i in active}:
            pair = []
            for i in (2 * parent, 2 * parent + 1):
                pair.append(active[i] if i in active else proof[level, i])
            parents[parent] = internal(*pair)
            calls += 1
        active = parents
    return active[0], calls


def main():
    print("leaves   placement   individual_siblings   batch_siblings   batch_bytes   batch_internal_hashes")
    for size in (1024, 65536):
        tree = make_tree(size)
        depth = len(tree) - 1
        for placement, indices in [
            ("adjacent", list(range(10))),
            ("spread", [i * size // 10 for i in range(10)]),
        ]:
            leaves = {i: tree[0][i] for i in indices}
            for i in indices:
                one = open_batch(tree, [i])
                root, calls = reconstruct({i: leaves[i]}, one, depth)
                assert (root, calls, len(one)) == (tree[-1][0], depth, depth)
            proof = open_batch(tree, indices)
            root, calls = reconstruct(leaves, proof, depth)
            assert root == tree[-1][0]
            altered = proof.copy()
            altered[next(iter(proof))] = bytes(32)
            assert reconstruct(leaves, altered, depth)[0] != root
            assert calls == len(proof) + len(indices) - 1
            print(f"{size:6}   {placement:9}   {len(indices)*depth:19}   {len(proof):14}   {32*len(proof):11}   {calls:21}")


if __name__ == "__main__":
    main()
