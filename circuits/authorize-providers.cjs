const { createPrivateKey, createPublicKey, sign } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { randomBlind } = require("./demo-runtime.cjs");
const { normalize, providerHasher, committedInput } = require("./provider-input.cjs");
const { PUBLIC_KEYS, endorsementMessage } = require("./verify-providers.cjs");

// Caller authenticates and normalizes its sources before invoking this step.
// Authorizing a snapshot with no qualifying four is permitted. The issuer
// never chooses the private subset and only certifies the normalized records.
function authorize(normalized, hash, issuerKey) {
    if (issuerKey.asymmetricKeyType !== "ed25519") throw new Error("Expected an Ed25519 normalizer key");
    const selectionBlind = randomBlind();
    const evidenceBlind = randomBlind();
    const input = committedInput(hash, normalized, selectionBlind, evidenceBlind);
    const publicData = Object.fromEntries(PUBLIC_KEYS.map((key) => [key, input[key]]));
    const fields = PUBLIC_KEYS.map((key) => publicData[key]);
    const endorsement = sign(null, endorsementMessage(fields), issuerKey).toString("base64");
    const issuer = createPublicKey(issuerKey).export({ type: "spki", format: "pem" });
    return { selectionBlind, evidenceBlind, publicData, issuer, endorsement };
}

if (require.main === module) {
    async function main() {
        if (process.argv.length !== 5) {
            throw new Error("Usage: node authorize-providers.cjs SNAPSHOT.json ISSUER-PRIVATE.pem NEW_DIR");
        }
        const [, , snapshot, pem, directory] = process.argv;
        const normalized = normalize(JSON.parse(fs.readFileSync(snapshot, "utf8")));
        const key = createPrivateKey(fs.readFileSync(pem));
        const authorization = authorize(normalized, await providerHasher(), key);
        fs.mkdirSync(directory, { mode: 0o700 });
        try {
            const pins = { ...authorization.publicData, issuer: authorization.issuer };
            fs.writeFileSync(path.join(directory, "authorization.json"), JSON.stringify(authorization), { mode: 0o600 });
            fs.writeFileSync(path.join(directory, "pins.json"), JSON.stringify(pins));
        } catch (error) {
            fs.rmSync(directory, { recursive: true, force: true });
            throw error;
        }
    }
    main().catch((error) => { console.error(error.message); process.exitCode = 1; });
}

module.exports = { authorize };
