// Prepare a route directory outside the selector. Send its openings only to
// the prover. Tag 32 hashes records and tag 34 pads unused leaves.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { fieldId, randomBlind } = require("./demo-runtime.cjs");
const { providerHasher } = require("./provider-input.cjs");

function buildRole(hash, directory, role, rows) {
    assert.equal(role, 1, "Expected route records");
    assert.ok(Array.isArray(rows) && rows.length <= 1024, "Directory capacity exceeded");
    assert.equal(new Set(rows.map(r => r.node)).size, rows.length, "Duplicate directory key");
    const openings = rows.map(() => ({ salt: randomBlind(), branch: [], pick: [] }));
    const levels = [Array(1024).fill(hash([34, directory, 0, 0, 0]))];
    rows.forEach(({ node, mask }, i) => {
        assert.match(node, /^[1-9][0-9]{0,74}$/);
        assert.ok(BigInt(node) < 1n << 248n);
        assert.ok(Number.isInteger(mask) && mask > 0 && mask < 65536, "Bad mask");
        levels[0][i] = hash([32, directory, node, mask, openings[i].salt]);
    });
    for (let h = 0; h < 5; h++) {
        const children = levels[h], parents = [];
        for (let j = 0; j < children.length; j += 4) {
            parents.push(hash(children.slice(j, j + 4)));
        }
        levels.push(parents);
    }
    for (const [i, opening] of openings.entries()) {
        let index = i;
        for (let h = 0; h < 5; h++) {
            const start = index - index % 4;
            opening.branch.push(levels[h].slice(start, start + 4));
            opening.pick.push([0, 1, 2, 3].map(j => Number(j === index % 4)));
            index = Math.floor(index / 4);
        }
    }
    return { root: levels[5][0], openings };
}

// Convenience for independent in-memory circuit tests.
function buildDirectory(hash, directory, rows) {
    const { root, openings } = buildRole(hash, directory, 1,
        rows.map(row => ({ node: row.node, mask: row.upper })));
    return { routeRoot: root, openings };
}

async function main() {
    const { directory, role, rows } = JSON.parse(fs.readFileSync(0, "utf8"));
    assert.match(directory, /^[0-9a-f]{64}$/);
    const entries = rows.map(({ key, mask }) => {
        assert.ok(typeof key === "string" && key && key === key.trim() &&
            Buffer.from(key).toString() === key);
        return { node: fieldId("node", key), mask };
    });
    const tree = buildRole(await providerHasher(), fieldId("directory", directory), role, entries);
    process.stdout.write(JSON.stringify(tree));
}

module.exports = { buildDirectory, buildRole };
if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });
