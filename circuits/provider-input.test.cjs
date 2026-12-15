const assert = require("node:assert/strict");
const test = require("node:test");
const example = require("./provider-example.json");
const { normalize, pickFour, providerHasher, committedInput } = require("./provider-input.cjs");

test("private subset search agrees with all six pairwise comparisons", () => {
    const home = [1, 2, 4, 8, 1, 2, 4, 8, 1, 2];
    const groups = [];
    for (let a = 0; a < 7; a++) {
        for (let b = a + 1; b < 8; b++) {
            for (let c = b + 1; c < 9; c++) {
                for (let d = c + 1; d < 10; d++) groups.push([a, b, c, d]);
            }
        }
    }
    function qualify(masks, group) {
        return group.every((i, k) => group.slice(k + 1).every((j) => (masks[i] & masks[j]) === 0));
    }
    let count = 0;
    for (let bypass = 0; bypass < 1024; bypass++) {
        const masks = home.map((p, i) => p | (bypass & (1 << i) ? 0 : 16));
        const picked = pickFour(masks);
        assert.equal(picked !== null, groups.some((g) => qualify(masks, g)));
        if (picked) {
            const positions = picked.flatMap((x, i) => x ? [i] : []);
            assert.equal(positions.length, 4);
            assert.equal(qualify(masks, positions), true);
            count++;
        }
    }
    assert.equal(count, 861);
});

test("unknown upper sets cover the whole verifier-approved namespace", () => {
    const snapshot = structuredClone(example);
    const { upper } = normalize(snapshot);
    assert.equal(upper[1], 31);
    snapshot.rows.forEach((row) => { row.upper = null; });
    assert.equal(pickFour(normalize(snapshot).upper), null);
    snapshot.providers = Array.from({ length: 16 }, (_, i) => "p" + i);
    assert.equal(normalize(snapshot).upper[0], 65535);
    snapshot.rows[0].upper = ["p15"];
    assert.equal(normalize(snapshot).upper[0], 32768);
    snapshot.rows[0].upper = [];
    assert.equal(normalize(snapshot).upper[0], 0);
});

test("malformed and out-of-profile inputs cannot silently drop dependencies", () => {
    for (const mutate of [
        (s) => { delete s.rows[0].upper; },
        (s) => { s.rows[0].upper = ["unregistered-provider"]; },
        (s) => { s.rows[0].upper = ["home-a", "home-a"]; },
        (s) => { s.rows[0].node = s.rows[1].node; },
        (s) => { s.rows[0].node = "a\ud800"; },
        (s) => { s.rows.pop(); },
        (s) => { s.providers.push(s.providers[0]); },
        (s) => { s.providers = Array.from({ length: 17 }, (_, i) => String(i)); },
        (s) => { s.epoch = "18446744073709551616"; },
        (s) => { s.epoch = "01"; },
        (s) => { s.epoch = "17\n"; },
        (s) => { s.context = "deadbeef"; }
    ]) {
        const snapshot = structuredClone(example);
        mutate(snapshot);
        assert.throws(() => normalize(snapshot));
    }
});

test("evidence commitment binds masks, ordered namespace, external context and roster", async () => {
    const hash = await providerHasher();
    const original = committedInput(hash, normalize(example), "11", "12");
    for (const mutate of [
        (s) => { s.rows[0].upper = []; },
        (s) => { s.providers.reverse(); },
        (s) => { s.context = "01".repeat(32); },
        (s) => { s.rows.reverse(); },
        (s) => { s.epoch = "18"; }
    ]) {
        const snapshot = structuredClone(example);
        mutate(snapshot);
        const changed = committedInput(hash, normalize(snapshot), "11", "12");
        assert.notEqual(changed.evidence, original.evidence);
    }
});
