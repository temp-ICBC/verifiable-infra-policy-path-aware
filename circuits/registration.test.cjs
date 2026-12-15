const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { before, test } = require("node:test");
const { fieldId } = require("./demo-runtime.cjs");
const { providerHasher } = require("./provider-input.cjs");
const { buildRole } = require("./committee-directory.cjs");
const { registration } = require("./registration.cjs");

const directory = "a3".repeat(32);
const d = fieldId("directory", directory);
const row = { key: "validator-1", mask: 65535, salt: String((1n << 248n) - 1n) };
let hash;
before(async () => { hash = await providerHasher(); });
const request = data => registration(hash, { directory, ...data });

test("validator leaves, log root and prover branches reproduce the existing directory", () => {
    for (const n of [0, 1, 4, 5, 100, 1024]) {
        const keys = Array.from({ length: n }, (_, i) => "validator-" + i);
        const inputs = keys.map((key, i) => ({ node: fieldId("node", key), mask: i + 1 }));
        const { root, openings } = buildRole(hash, d, 1, inputs);
        const rows = keys.map((key, i) => ({ key, mask: inputs[i].mask, salt: openings[i].salt }));
        const { leaves } = request({ action: "commit", rows });
        assert.deepEqual(leaves, openings.map((op, i) => op.branch[0][i % 4]));
        assert.deepEqual(request({ action: "root", leaves }), { root });
        assert.deepEqual(request({ action: "open", leaves }), {
            root, openings: openings.map(({ branch, pick }) => ({ branch, pick }))
        });
    }
});

test("an independently computed root binds all submitted rows and their order", () => {
    const leaf = (changes = {}) => request({ action: "commit", rows: [{ ...row, ...changes }] }).leaves[0];
    const first = leaf();
    const second = leaf({ key: "validator-2" });
    const root = leaves => request({ action: "root", leaves }).root;
    const pinned = root([first, second]);
    for (const changed of [{ salt: "1" }, { mask: 1 }, { key: "validator-3" }]) {
        assert.notEqual(root([leaf(changed), second]), pinned);
    }
    assert.notEqual(root([second, first]), pinned);
    assert.notEqual(root([first]), pinned);
    assert.notEqual(request({ action: "root", leaves: [first, second],
        directory: "00".repeat(32) }).root, pinned);
});

test("reject noncanonical, ambiguous or oversized registration inputs", () => {
    const commit = rows => request({ action: "commit", rows });
    const root = leaves => request({ action: "root", leaves });
    for (const key of ["", " ", " a", "a\t", "a\0b", "e\u0301", "\ud800", 1, null]) {
        assert.throws(() => commit([{ ...row, key }]));
    }
    for (const mask of [0, -1, 1.5, 65536, "1", false, null]) {
        assert.throws(() => commit([{ ...row, mask }]));
    }
    for (const salt of ["", "0", "01", " 1", "1\n", "-1", String(1n << 248n), 1, false]) {
        assert.throws(() => commit([{ ...row, salt }]));
    }
    for (const leaf of ["", "01", "-1", "1e2", "1\n", 1, false, {}, null,
        "21888242871839275222246405745257275088548364400416034343698204186575808495617",
        hash([34, d, 0, 0, 0])]) {
        assert.throws(() => root([leaf]));
    }
    assert.throws(() => commit([row, { ...row, salt: "1" }]), /Duplicate/);
    assert.throws(() => root(["1", "1"]), /Duplicate/);
    assert.throws(() => commit(Array(1025).fill(row)), /count/);
    assert.throws(() => root(Array(1025).fill("1")), /count/);
    assert.throws(() => commit([{ ...row, extra: true }]));
    assert.throws(() => request({ action: "open", leaves: ["1"], rows: [row] }));
    assert.throws(() => request({ action: "private", leaves: ["1"] }));
    for (const bad of [directory.toUpperCase(), directory.slice(1), "", null, [directory]]) {
        assert.throws(() => request({ action: "root", directory: bad, leaves: ["1"] }));
    }
});

test("single and stream transports return only requested outputs and redact invalid requests", t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "registration-test-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    function cli(input, ...args) {
        const files = ["input", "output", "error"].map(f => path.join(dir, f));
        fs.writeFileSync(files[0], input);
        const stdio = files.map((f, i) => fs.openSync(f, i === 0 ? "r" : "w"));
        try {
            const result = spawnSync(process.execPath, [require.resolve("./registration.cjs"), ...args],
                { stdio, timeout: 15000 });
            if (result.error) throw result.error;
            return { status: result.status, stdout: fs.readFileSync(files[1], "utf8"),
                stderr: fs.readFileSync(files[2], "utf8") };
        } finally {
            stdio.forEach(fd => fs.closeSync(fd));
        }
    }
    const data = { directory, action: "commit", rows: [row] };
    const { leaves } = request(data);
    const cmd = JSON.stringify(data);
    const single = cli(cmd);
    assert.equal(single.status, 0);
    assert.deepEqual(JSON.parse(single.stdout), { leaves });
    const bad = cli("SECRET SALT");
    assert.notEqual(bad.status, 0);
    assert.equal(bad.stdout, "");
    assert.doesNotMatch(bad.stderr, /SECRET/);
    const root = { action: "root", directory, leaves };
    const stream = cli([cmd, "SECRET SALT", JSON.stringify(root)].join("\n"), "--stream");
    assert.equal(stream.status, 0);
    assert.equal(stream.stderr, "");
    assert.deepEqual(stream.stdout.trim().split("\n").map(line => JSON.parse(line)),
        [{ leaves }, { error: "Invalid registration request" }, request(root)]);
});
