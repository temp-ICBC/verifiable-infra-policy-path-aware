pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// Every private vector uses the order committed by the ten distinct keys.
template CommitteeKeys() {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input selectionBlind;
    signal input node[10];

    component epochBits = Num2Bits(64);
    epochBits.in <== epoch;

    component keys = Poseidon(14);
    keys.inputs[0] <== 1;
    keys.inputs[1] <== scope;
    keys.inputs[2] <== epoch;
    keys.inputs[3] <== selectionBlind;
    component emptyNode[10];
    component sameNode[10][10];
    for (var i = 0; i < 10; i++) {
        keys.inputs[4+i] <== node[i];
        emptyNode[i] = IsZero();
        emptyNode[i].in <== node[i];
        emptyNode[i].out === 0;
        for (var j = 0; j < i; j++) {
            sameNode[i][j] = IsEqual();
            sameNode[i][j].in[0] <== node[i];
            sameNode[i][j].in[1] <== node[j];
            sameNode[i][j].out === 0;
        }
    }
    keys.out === selection;
}

// Bind a private vector to the same selection and context in each policy.
template CommitteeRows(tag) {
    signal input selection;
    signal input context;
    signal input blind;
    signal input rows[10];
    signal input commitment;

    component h = Poseidon(14);
    h.inputs[0] <== tag;
    h.inputs[1] <== selection;
    h.inputs[2] <== context;
    h.inputs[3] <== blind;
    for (var i = 0; i < 10; i++) {
        h.inputs[4+i] <== rows[i];
    }
    h.out === commitment;
}

// The same AS union is used for the exposure cap and the private quartet.
// Every bit denotes one AS, including source and destination ASes.
template CommitteePolicy() {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input context;
    signal input stakes;
    signal input capBps;
    signal input evidence;

    signal input selectionBlind;
    signal input stakeBlind;
    signal input evidenceBlind;
    signal input node[10];
    signal input weight[10];
    signal input upper[10];
    signal input picked[10];

    component keys = CommitteeKeys();
    keys.scope <== scope;
    keys.epoch <== epoch;
    keys.selection <== selection;
    keys.selectionBlind <== selectionBlind;
    keys.node <== node;

    component stakeRows = CommitteeRows(21);
    stakeRows.selection <== selection;
    stakeRows.context <== context;
    stakeRows.blind <== stakeBlind;
    stakeRows.rows <== weight;
    stakeRows.commitment <== stakes;

    component masks = CommitteeRows(5);
    masks.selection <== selection;
    masks.context <== context;
    masks.blind <== evidenceBlind;
    masks.rows <== upper;
    masks.commitment <== evidence;

    component capBits = Num2Bits(14);
    capBits.in <== capBps;
    component validCap = LessEqThan(14);
    validCap.in[0] <== capBps;
    validCap.in[1] <== 10000;
    validCap.out === 1;

    component maskBits[10];
    component emptyMask[10];
    component stakeBits[10];
    component zeroStake[10];
    var total = 0;
    var count = 0;
    for (var i = 0; i < 10; i++) {
        maskBits[i] = Num2Bits(16);
        maskBits[i].in <== upper[i];
        emptyMask[i] = IsZero();
        emptyMask[i].in <== upper[i];
        emptyMask[i].out === 0;
        stakeBits[i] = Num2Bits(64);
        stakeBits[i].in <== weight[i];
        zeroStake[i] = IsZero();
        zeroStake[i].in <== weight[i];
        zeroStake[i].out === 0;
        total += weight[i];
        picked[i] * (picked[i] - 1) === 0;
        count += picked[i];
    }
    count === 4;

    signal limit <== capBps * total;
    signal exposure[16][10];
    signal active[16][10];
    component withinCap[16];
    for (var j = 0; j < 16; j++) {
        var exposed = 0;
        var uses = 0;
        for (var i = 0; i < 10; i++) {
            exposure[j][i] <== maskBits[i].out[j] * weight[i];
            exposed += exposure[j][i];
            active[j][i] <== maskBits[i].out[j] * picked[i];
            uses += active[j][i];
        }
        // Both products are below 10001 * 10 * 2^64 < 2^82.
        withinCap[j] = LessEqThan(82);
        withinCap[j].in[0] <== 10000 * exposed;
        withinCap[j].in[1] <== limit;
        withinCap[j].out === 1;
        // The AS must occur at most once in the chosen quartet.
        uses * (uses - 1) === 0;
    }
}
