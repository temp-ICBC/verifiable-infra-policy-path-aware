const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, randomBytes } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildPoseidon } = require("circomlibjs");

function fieldId(type, text) {
    const digest = createHash("sha256").update("zk-scion/attachment/v1/" + type + "\0")
        .update(text, "utf8").digest("hex");
    return BigInt("0x" + digest.slice(0, 62)).toString();
}

function randomBlind() {
    return BigInt("0x" + randomBytes(31).toString("hex")).toString();
}

async function fixtureInputs() {
    const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, "../policy/example.json")));
    const ids = fixture.selected.map((name) => fieldId("node", name));
    const attachments = fixture.selected.map((name) => fixture.nodes[name]);
    const scope = fieldId("scope", "example-mix-directory");
    const epoch = "17";
    const selectionBlind = randomBlind();
    const evidenceBlind = randomBlind();
    const poseidon = await buildPoseidon();
    const hash = (values) => poseidon.F.toString(poseidon(values.map(BigInt)));
    function inputFor(node = ids, asn = attachments) {
        const selection = hash([1, scope, epoch, selectionBlind, ...node]);
        const evidence = hash([2, selection, evidenceBlind, ...asn]);
        return { scope, epoch, selection, evidence, node, asn, selectionBlind, evidenceBlind };
    }
    return { fixture, ids, attachments, scope, epoch, hash, inputFor };
}

function createRunner(build, circuit, power) {
    const jsDir = circuit + "_js";
    const localSnark = path.join(__dirname, "node_modules", ".bin", "snarkjs");
    const snark = process.env.SNARKJS || (fs.existsSync(localSnark) ? localSnark : "snarkjs");
    const read = (name) => JSON.parse(fs.readFileSync(path.join(build, name)));
    function run(cmd, args, quiet = true) {
        if (!quiet) return execFileSync(cmd, args, { cwd: build, stdio: "inherit" });
        const logPath = path.join(build, "last-command.log");
        const fd = fs.openSync(logPath, "w");
        try {
            execFileSync(cmd, args, { cwd: build, stdio: ["ignore", fd, fd] });
        } catch (error) {
            error.message += "\n" + fs.readFileSync(logPath, "utf8");
            throw error;
        } finally {
            fs.closeSync(fd);
        }
    }
    function compile() {
        const lib = path.dirname(path.dirname(require.resolve("circomlib")));
        run(process.env.CIRCOM || "circom", [path.join(__dirname, circuit + ".circom"),
            "-l", lib, "--O2", "--r1cs", "--wasm", "-o", build], false);
    }
    function witness(instance) {
        fs.writeFileSync(path.join(build, "input.json"), JSON.stringify(instance));
        run(process.execPath, [path.join(jsDir, "generate_witness.js"),
            path.join(jsDir, circuit + ".wasm"), "input.json", "witness.wtns"]);
    }
    function expectBadWitness(instance) {
        assert.throws(() => witness(instance), /Assert Failed/);
    }
    function setup() {
        let ptau = process.env.PTAU && path.resolve(process.env.PTAU);
        if (!ptau) {
            run(snark, ["powersoftau", "new", "bn128", String(power), "phase1.ptau"]);
            run(snark, ["powersoftau", "contribute", "phase1.ptau", "phase1-contributed.ptau",
                "--name=local-test", "-e=" + randomBytes(32).toString("hex")]);
            run(snark, ["powersoftau", "prepare", "phase2", "phase1-contributed.ptau", "local.ptau"]);
            ptau = path.join(build, "local.ptau");
        }
        run(snark, ["groth16", "setup", circuit + ".r1cs", ptau, "initial.zkey"]);
        run(snark, ["zkey", "contribute", "initial.zkey", "test.zkey", "--name=local-test",
            "-e=" + randomBytes(32).toString("hex")]);
        run(snark, ["zkey", "export", "verificationkey", "test.zkey", "vk.json"]);
        return read("vk.json");
    }
    function provePrepared() {
        run(snark, ["groth16", "prove", "test.zkey", "witness.wtns", "proof.json", "public.json"]);
        return { proof: read("proof.json"), publicSignals: read("public.json") };
    }
    function prove(instance) {
        witness(instance);
        return provePrepared();
    }
    function importProvingKey(source) {
        fs.copyFileSync(source, path.join(build, "test.zkey"));
    }
    function exportProvingKey(target) {
        fs.copyFileSync(path.join(build, "test.zkey"), target, fs.constants.COPYFILE_EXCL);
    }
    function exportWitnessGenerator(dir) {
        fs.mkdirSync(path.join(dir, jsDir), { mode: 0o700 });
        const wasm = path.join(jsDir, circuit + ".wasm");
        fs.copyFileSync(path.join(build, wasm), path.join(dir, wasm), fs.constants.COPYFILE_EXCL);
    }
    return { compile, witness, expectBadWitness, setup, prove, provePrepared, importProvingKey,
        exportProvingKey, exportWitnessGenerator };
}

function runDemo(circuit, power, demo) {
    const build = fs.mkdtempSync(path.join(os.tmpdir(), "scion-" + circuit + "-"));
    async function execute() {
        try {
            await demo(createRunner(build, circuit, power));
        } finally {
            fs.rmSync(build, { recursive: true, force: true });
        }
    }
    // snarkjs maintains a worker pool after successful verification.
    execute().then(() => process.exit(0), (error) => { console.error(error); process.exit(1); });
}

module.exports = { fieldId, fixtureInputs, randomBlind, runDemo };
