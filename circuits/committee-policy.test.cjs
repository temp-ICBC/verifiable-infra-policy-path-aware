// Exercise the compiled constraints directly, bypassing the bridge's input checks.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { providerHasher } = require("./provider-input.cjs");
const { buildDirectory } = require("./committee-directory.cjs");

// Model an issuer accepting even duplicate keys and out-of-range masks. Sparse
// branches with arbitrary unused siblings let us test the policy gates alone.
function syntheticOpenings(hash, directory, rows) {
    const openings = rows.map((_, i) => ({ salt: String(100 + i), branch: [], pick: [] }));
    let level = rows.map((row, i) => hash([32, directory, row.node, row.upper, openings[i].salt]));
    for (let depth = 0; depth < 5; depth++) {
        while (level.length % 4) level.push("0");
        for (const [i, record] of openings.entries()) {
            const index = i >> (2 * depth);
            const start = index - index % 4;
            record.branch.push(level.slice(start, start + 4));
            record.pick.push([0,1,2,3].map(digit => Number(digit === index % 4)));
        }
        const next = [];
        for (let i = 0; i < level.length; i += 4) next.push(hash(level.slice(i, i + 4)));
        level = next;
    }
    return { routeRoot: level[0], openings };
}

async function check(build) {
    const lib = path.dirname(path.dirname(require.resolve("circomlib")));
    execFileSync(process.env.CIRCOM || "circom", [path.join(__dirname, "committee-policy.circom"),
        "-l", lib, "--O2", "--wasm", "-o", build], { stdio: "inherit" });
    const dir = path.join(build, "committee-policy_js");
    const calculator = await require(path.join(dir, "witness_calculator.js"))(
        fs.readFileSync(path.join(dir, "committee-policy.wasm")));
    const witness = input => calculator.calculateWitness(input, true);
    const hash = await providerHasher();

    // Rebuild every committee commitment after changing any private input.
    function committed(changes = {}) {
        const data = {
            scope: 2, epoch: 3, context: 4, capBps: 4000, directory: "456",
            selectionBlind: 5, stakeBlind: 7, evidenceBlind: 8,
            node: [1,2,3,4,5,6,7,8,9,10], weight: Array(10).fill(10),
            upper: [1,2,4,8,7,3,4,2,5,8],
            picked: [1,1,1,1,0,0,0,0,0,0], ...changes
        };
        const { scope, epoch, context, selectionBlind, node, weight, upper } = data;
        const selection = hash([1, scope, epoch, selectionBlind, ...node]);
        return { ...data, selection,
            stakes: hash([21, selection, context, data.stakeBlind, ...weight]),
            evidence: hash([5, selection, context, data.evidenceBlind, ...upper]) };
    }

    function input(changes = {}, issue = syntheticOpenings) {
        const data = committed(changes);
        const rows = data.node.map((key, i) => ({
            node: String(key), upper: data.upper[i]
        }));
        const { routeRoot, openings } = issue(hash, data.directory, rows);
        const pack = name => openings.map(o => o[name]);
        return { ...data, routeRoot, salt: pack("salt"), branch: pack("branch"), pick: pack("pick") };
    }

    const signals = ["scope", "epoch", "selection", "context", "stakes", "capBps", "evidence",
        "directory", "routeRoot"];
    const original = input({}, buildDirectory);
    const valid = [original, input(), input({ weight: Array(10).fill(((1n << 64n) - 1n).toString()) }),
        input({ upper: [1,2,4,32768,7,3,4,2,5,8] }),
        input({ upper: [1,2,4,8,65535,65535,65535,65535,65535,65535], capBps: 7000 })];
    for (const data of valid) {
        const wires = await witness(data);
        assert.deepEqual(wires.slice(1, signals.length + 1).map(String), signals.map(k => String(data[k])));
    }

    const invalid = {
        "cap one basis point too low": input({ capBps: 3999 }),
        "unselected members exceed cap": input({ upper: [1,2,4,8,7,3,4,2,5,9] }),
        "high AS bit exceeds cap": input({ upper: [1,2,4,8,32768,32768,32768,32768,32768,9] }),
        "unselected weight pushes exposure above cap": input({ weight: [10,10,10,10,10,11,10,10,10,10] }),
        "zero voting weight": input({ weight: [10,10,10,10,10,10,10,10,10,0], capBps: 10000 }),
        "weight overflow": input({ weight: Array(10).fill((1n << 64n).toString()) }),
        "cap above 100%": input({ capBps: 10001 }),
        "cap encoding overflow": input({ capBps: 16384 }),
        "empty unselected mask": input({ upper: [1,2,4,8,7,3,4,2,5,0] }),
        "empty selected mask": input({ upper: [0,2,4,8,7,3,4,2,5,8] }),
        "overlapping selected masks": input({ upper: [1,2,4,9,7,3,4,2,16,8] }),
        "three selected keys": input({ picked: [1,1,1,0,0,0,0,0,0,0] }),
        "nonbinary selector": input({ picked: [2,1,1,0,0,0,0,0,0,0] }),
        "duplicate key": input({ node: [1,2,3,4,5,6,7,8,9,1] }),
        "epoch overflow": input({ epoch: (1n << 64n).toString() }),
        "AS mask overflow": input({ upper: [1,2,4,8,7,3,4,2,5,65536] })
    };
    for (const field of ["selection", "stakes", "context", "evidence",
                         "directory", "routeRoot"]) {
        invalid["substituted " + field] = { ...original, [field]: 123 };
    }
    // Each alternative satisfies both policy checks if independently certified.
    // Given the original root, even recomputing all commitments cannot substitute it.
    const substitutions = {
        "new selected route": { upper: [16,2,4,8,7,3,4,2,5,1] },
        "new unselected route": { upper: [1,2,4,8,7,3,4,2,5,16] },
        "new validator": { node: [11,2,3,4,5,6,7,8,9,10] }
    };
    for (const [name, change] of Object.entries(substitutions)) {
        await witness(input(change));
        invalid[name] = { ...original, ...committed(change) };
    }
    // A directory that certifies a failing condition cannot support the
    // passing commitments, even if a prover replaces the complete vector.
    invalid["concealed excessive AS exposure"] = {
        ...input({ upper: [1,2,4,8,7,3,4,2,5,9] }, buildDirectory), ...committed()
    };
    invalid["concealed shared AS"] = {
        ...input({ upper: [1,1,1,1,2,2,2,4,4,4] }, buildDirectory), ...committed()
    };
    const edited = mutate => {
        const data = structuredClone(original);
        mutate(data);
        return data;
    };
    invalid["changed salt"] = edited(d => { d.salt[9] = "123"; });
    invalid["changed sibling"] = edited(d => {
        const j = d.pick[9][2].findIndex(x => Number(x) === 0);
        d.branch[9][2][j] = "123";
    });
    invalid["missing selector"] = edited(d => { d.pick[2][3].fill(0); });
    invalid["nonbinary branch selector"] = edited(d => { d.pick[4][4] = [2,-1,0,0]; });
    invalid["reused opening for another validator with identical AS mask"] = edited(d => {
        for (const name of ["branch", "salt", "pick"]) d[name][6] = d[name][2];
    });
    for (const [label, data] of Object.entries(invalid)) {
        await assert.rejects(witness(data), /Assert Failed/, label);
    }
    console.log("Accepted %d valid witnesses and rejected %d invalid ones.",
        valid.length + Object.keys(substitutions).length, Object.keys(invalid).length);
}

const build = fs.mkdtempSync(path.join(os.tmpdir(), "committee-policy-test-"));
check(build).finally(() => fs.rmSync(build, { recursive: true, force: true }))
    .catch(error => { console.error(error); process.exitCode = 1; });
