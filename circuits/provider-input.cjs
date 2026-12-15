const { buildPoseidon } = require("circomlibjs");
const { fieldId } = require("./demo-runtime.cjs");

function requireKeys(obj, keys) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj) ||
        Object.keys(obj).length !== keys.length || keys.some((k) => !Object.hasOwn(obj, k))) {
        throw new Error("Expected exactly these fields: " + keys.join(", "));
    }
}

function validLabel(s) {
    return typeof s === "string" && s.length > 0 && s.trim() === s &&
        s.normalize("NFC") === s && Buffer.from(s, "utf8").toString("utf8") === s;
}

function normalize(snapshot) {
    requireKeys(snapshot, ["scope", "epoch", "context", "providers", "rows"]);
    const { providers, rows } = snapshot;
    if (!validLabel(snapshot.scope) || typeof snapshot.epoch !== "string" ||
        !/^(0|[1-9][0-9]{0,19})$/.test(snapshot.epoch) || /[^0-9]/.test(snapshot.epoch) ||
        BigInt(snapshot.epoch) >= 1n << 64n ||
        typeof snapshot.context !== "string" || snapshot.context.length !== 64 ||
        /[^a-f0-9]/.test(snapshot.context)) {
        throw new Error("Invalid scope, epoch or context digest");
    }
    if (!Array.isArray(providers) || providers.length === 0 || providers.length > 16 ||
        !providers.every(validLabel) || new Set(providers).size !== providers.length) {
        throw new Error("Expected one to sixteen distinct provider identifiers");
    }
    if (!Array.isArray(rows) || rows.length !== 10) throw new Error("Expected ten ordered rows");
    const bits = new Map(providers.map((provider, i) => [provider, 1 << i]));
    const upper = [];
    const node = [];
    for (const row of rows) {
        requireKeys(row, ["node", "upper"]);
        if (!validLabel(row.node)) throw new Error("Invalid service key identifier");
        node.push(fieldId("node", row.node));
        if (row.upper === null) {
            upper.push((1 << providers.length) - 1);
        } else {
            if (!Array.isArray(row.upper) || new Set(row.upper).size !== row.upper.length ||
                !row.upper.every((p) => bits.has(p))) {
                throw new Error("Invalid upper envelope");
            }
            upper.push(row.upper.reduce((mask, provider) => mask | bits.get(provider), 0));
        }
    }
    if (new Set(node).size !== 10) throw new Error("Expected ten distinct service keys");
    return {
        scope: fieldId("scope", snapshot.scope),
        epoch: snapshot.epoch,
        context: fieldId("provider-context", JSON.stringify([snapshot.context, providers])),
        upper, node
    };
}

// The flags are the prover's private witness. Any feasible choice is valid.
function pickFour(upper) {
    const chosen = [];
    function search(start, used) {
        if (chosen.length === 4) return true;
        for (let i = start; i <= upper.length - (4 - chosen.length); i++) {
            if ((upper[i] & used) !== 0) continue;
            chosen.push(i);
            if (search(i + 1, used | upper[i])) return true;
            chosen.pop();
        }
        return false;
    }
    if (!search(0, 0)) return null;
    return upper.map((_, i) => Number(chosen.includes(i)));
}

async function providerHasher() {
    const poseidon = await buildPoseidon();
    return (values) => poseidon.F.toString(poseidon(values.map(BigInt)));
}

function committedInput(hash, normalized, selectionBlind, evidenceBlind) {
    const { scope, epoch, node, context, upper } = normalized;
    const selection = hash([1, scope, epoch, selectionBlind, ...node]);
    const evidence = hash([5, selection, context, evidenceBlind, ...upper]);
    return { ...normalized, selectionBlind, evidenceBlind, selection, evidence };
}

module.exports = { normalize, pickFour, providerHasher, committedInput };
