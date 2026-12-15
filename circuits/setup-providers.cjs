const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { runDemo } = require("./demo-runtime.cjs");

const merkle = process.argv[3] === "--merkle";
const circuit = merkle ? "providers-merkle" : "providers";
runDemo(circuit, merkle ? 13 : 11, async (runner) => {
    if (process.argv.length !== (merkle ? 4 : 3)) {
        throw new Error("Usage: node setup-providers.cjs NEW_KEY_DIR [--merkle]");
    }
    const directory = process.argv[2];
    fs.mkdirSync(directory, { mode: 0o700 });
    try {
        let start = performance.now();
        runner.compile();
        const compileMs = performance.now() - start;
        start = performance.now();
        const vkey = runner.setup();
        const setupMs = performance.now() - start;
        runner.exportProvingKey(path.join(directory, "proving.zkey"));
        fs.writeFileSync(path.join(directory, "vkey.json"), JSON.stringify(vkey));
        console.log(JSON.stringify({ circuit, compileMs, setupMs, status: "setup" }));
    } catch (error) {
        fs.rmSync(directory, { recursive: true, force: true });
        throw error;
    }
});
