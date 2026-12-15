// Compile only. Exercise the direct-enrollment relation independently of the bridge.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { providerHasher } = require("./provider-input.cjs");
const { buildDirectory } = require("./committee-directory.cjs");

// Use the signing keys' slot numbers, independent of the private Merkle selectors.
function pack(slots) {
    return slots.reduceRight((n, slot) => (n << 10n) + BigInt(slot), 0n).toString();
}

async function check(build) {
    const lib = path.dirname(path.dirname(require.resolve("circomlib")));
    const report = path.join(build, "compile.log");
    const fd = fs.openSync(report, "w");
    try {
        execFileSync(process.env.CIRCOM || "circom",
            [path.join(__dirname, "committee-direct.circom"), "-l", lib,
                "--O2", "--r1cs", "--wasm", "-o", build], { stdio: ["ignore", fd, "inherit"] });
    } finally {
        fs.closeSync(fd);
    }
    assert.match(fs.readFileSync(report, "utf8"), /public inputs:\s+10\b/);
    const dir = path.join(build, "committee-direct_js");
    const calculator = await require(path.join(dir, "witness_calculator.js"))(
        fs.readFileSync(path.join(dir, "committee-direct.wasm")));
    const witness = input => calculator.calculateWitness(input, true);
    const hash = await providerHasher();

    // Include both endpoints and positions on either side of base-four boundaries.
    const slots = [256, 1, 63, 4, 15, 16, 0, 511, 64, 1023];
    const masks = [1, 2, 4, 8, 7, 3, 4, 2, 5, 8];
    const directory = "456";
    const rows = Array.from({ length: 1024 }, (_, i) => ({ node: String(i + 1), upper: 1 }));
    slots.forEach((slot, i) => { rows[slot].upper = masks[i]; });
    const { routeRoot, openings } = buildDirectory(hash, directory, rows);

    // Recompute all three statement commitments after any private input change.
    function input(order = slots, changes = {}) {
        const data = {
            scope: 2, epoch: 3, context: 4, capBps: 4000, directory, routeRoot,
            selectionBlind: 5, stakeBlind: 7, evidenceBlind: 8,
            node: order.map(slot => rows[slot].node),
            upper: order.map(slot => rows[slot].upper),
            weight: Array(10).fill(10), picked: [1,1,1,1,0,0,0,0,0,0],
            positions: pack(order), ...changes
        };
        for (const field of ["salt", "branch", "pick"]) {
            data[field] = order.map(slot => openings[slot][field]);
        }
        const { scope, epoch, context, selectionBlind, node, weight, upper } = data;
        const selection = hash([1, scope, epoch, selectionBlind, ...node]);
        return { ...data, selection,
            stakes: hash([21, selection, context, data.stakeBlind, ...weight]),
            evidence: hash([5, selection, context, data.evidenceBlind, ...upper]) };
    }

    const original = input();
    const swapped = [...slots];
    [swapped[2], swapped[6]] = [swapped[6], swapped[2]]; // Equal masks, different owners.
    const reordered = input(swapped);
    const valid = [original, reordered, input(slots, { weight: Array(10).fill(1) })];
    const signals = ["scope", "epoch", "selection", "context", "stakes", "capBps",
        "evidence", "directory", "routeRoot", "positions"];
    for (const data of valid) {
        const wires = await witness(data);
        assert.deepEqual(wires.slice(1, 11).map(String), signals.map(k => String(data[k])));
    }

    const edit = change => {
        const data = structuredClone(original);
        change(data);
        return data;
    };
    const invalid = {
        "different signature owners": { ...original, positions: reordered.positions },
        "reordered committee with old slots": { ...reordered, positions: original.positions },
        "high bit outside the ten slots": { ...original,
            positions: (BigInt(original.positions) + (1n << 100n)).toString() },
        "switched selected mask": input(slots, { upper: [16,2,4,8,7,3,4,2,5,8] }),
        "switched unselected mask": input(slots, { upper: [1,2,4,8,7,3,4,2,5,16] }),
        "altered sibling": edit(d => { d.branch[9][4][0] = "123"; }),
        "altered salt": edit(d => { d.salt[6] = "123"; }),
        "missing branch selector": edit(d => { d.pick[1][2].fill(0); }),
        "nonbinary branch selector": edit(d => { d.pick[2][4] = [2,-1,0,0]; }),
        "replaced opening for equal mask": edit(d => {
            for (const field of ["salt", "pick", "branch"]) d[field][2] = d[field][6];
        }),
        "substitute root": { ...original, routeRoot: "123" },
        "substitute context": { ...original, directory: "123" },
        "exposure one basis point above cap": input(slots, { capBps: 3999 }),
        "unselected vote exceeds cap": input(slots, { weight: [10,10,10,10,10,11,10,10,10,10] }),
        "overlapping group": input(slots, { picked: [1,1,1,0,1,0,0,0,0,0] }),
        "too few members in group": input(slots, { picked: [1,1,1,0,0,0,0,0,0,0] }),
        "duplicate member and opening": input([...slots.slice(0, 9), slots[3]])
    };
    // Change the audited owner of each seat in turn without invalidating any
    // opening, membership, policy or commitment. Only position binding can fail.
    slots.forEach((_, i) => {
        const wrong = [...slots];
        wrong[i] ^= 1 << i;
        invalid["wrong owner at seat " + i] = { ...original, positions: pack(wrong) };
    });
    for (const [label, data] of Object.entries(invalid)) {
        await assert.rejects(witness(data), /Assert Failed/, label);
    }
    console.log("Direct enrollment accepted %d valid witnesses and rejected %d invalid ones.",
        valid.length, Object.keys(invalid).length);
}

const build = fs.mkdtempSync(path.join(os.tmpdir(), "committee-direct-test-"));
check(build).finally(() => fs.rmSync(build, { recursive: true, force: true }))
    .catch(error => { console.error(error); process.exitCode = 1; });
