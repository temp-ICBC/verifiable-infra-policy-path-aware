// Validators commit locally. The independent log computes the root using
// only the ordered leaves. The prover obtains Merkle paths from that same list.
const fs = require("node:fs");
const { createInterface } = require("node:readline");
const { fieldId } = require("./demo-runtime.cjs");
const { providerHasher } = require("./provider-input.cjs");

const SCALAR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const DEPTH = 5;
const CAPACITY = 4 ** DEPTH;

function check(ok, reason) {
    if (!ok) throw new Error(reason);
}

function fields(obj, names) {
    check(obj && typeof obj === "object" && !Array.isArray(obj) &&
        Object.keys(obj).length === names.length && names.every(k => Object.hasOwn(obj, k)),
        "Unexpected or missing registration fields");
}

function decimal(s, limit) {
    return typeof s === "string" && /^(0|[1-9][0-9]{0,76})$/.test(s) && BigInt(s) < limit;
}

function commit(hash, directory, rows) {
    const nodes = new Set();
    const leaves = [];
    for (const row of rows) {
        fields(row, ["key", "mask", "salt"]);
        const { key, mask, salt } = row;
        check(typeof key === "string" && key && key === key.trim() &&
            !/[\x00-\x1f\x7f]/.test(key) && key === key.normalize("NFC") &&
            Buffer.from(key).toString() === key, "Invalid validator key");
        const node = fieldId("node", key);
        check(node !== "0" && !nodes.has(node), "Duplicate or zero validator identifier");
        nodes.add(node);
        check(Number.isInteger(mask) && mask > 0 && mask < 65536, "Invalid AS mask");
        check(decimal(salt, 1n << 248n) && salt !== "0", "Invalid salt");
        leaves.push(hash([32, directory, node, mask, salt]));
    }
    return leaves;
}

function registration(hash, request) {
    const { action, directory, rows } = request;
    check(["commit", "root", "open"].includes(action), "Unknown registration action");
    const input = action === "commit" ? "rows" : "leaves";
    fields(request, ["action", "directory", input]);
    check(typeof directory === "string" && /^[0-9a-f]{64}$/.test(directory), "Invalid directory");
    check(Array.isArray(request[input]) && request[input].length <= CAPACITY,
        "Invalid enrollment count");
    const d = fieldId("directory", directory);
    const leaves = action === "commit" ? commit(hash, d, rows) : request.leaves;
    let padding = hash([34, d, 0, 0, 0]);
    for (const leaf of leaves) {
        check(decimal(leaf, SCALAR) && leaf !== padding, "Invalid or reserved leaf");
    }
    check(new Set(leaves).size === leaves.length, "Duplicate leaf");
    if (action === "commit") return { leaves };

    // Implicit all-padding subtrees match the 1,024-slot committee circuit.
    // Salts never enter this part of the computation or the path response.
    const openings = action === "open" ? leaves.map(() => ({ branch: [], pick: [] })) : null;
    let level = leaves.slice();
    for (let h = 0; h < DEPTH; h++) {
        while (level.length % 4) level.push(padding);
        if (openings) {
            for (const [i, opening] of openings.entries()) {
                const index = i >> (2 * h);
                const start = index - index % 4;
                opening.branch.push(level.slice(start, start + 4));
                opening.pick.push([0, 1, 2, 3].map(j => Number(j === index % 4)));
            }
        }
        const next = [];
        for (let i = 0; i < level.length; i += 4) next.push(hash(level.slice(i, i + 4)));
        padding = hash(Array(4).fill(padding));
        level = next;
    }
    const root = level[0] ?? padding;
    return openings ? { root, openings } : { root };
}

async function main(args) {
    const stream = args.length === 1 && args[0] === "--stream";
    check(!args.length || stream, "Usage: registration.cjs [--stream]");
    const hash = await providerHasher();
    const run = text => JSON.stringify(registration(hash, JSON.parse(text))) + "\n";
    if (!stream) {
        process.stdout.write(run(fs.readFileSync(0, "utf8")));
        return;
    }
    const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of lines) {
        try {
            process.stdout.write(run(line));
        } catch {
            // JSON parser diagnostics can contain private enrollment data.
            process.stdout.write('{"error":"Invalid registration request"}\n');
        }
    }
}

module.exports = { registration };
if (require.main === module) main(process.argv.slice(2)).catch(() => {
    console.error("Invalid registration request");
    process.exitCode = 1;
});
