pragma circom 2.2.3;

include "committee-gates.circom";

// The verifier authenticates the route root and its directory
// descriptor separately. Each private opening has five base-four digits.
template OpenMask(tag) {
    signal input directory;
    signal input node;
    signal input mask;
    signal input salt;
    signal input branch[5][4];
    signal input pick[5][4];
    signal input root;

    component leaf = Poseidon(5);
    leaf.inputs[0] <== tag;
    leaf.inputs[1] <== directory;
    leaf.inputs[2] <== node;
    leaf.inputs[3] <== mask;
    leaf.inputs[4] <== salt;

    component parent[5];
    signal current[6];
    current[0] <== leaf.out;
    for (var level = 0; level < 5; level++) {
        parent[level] = Poseidon(4);
        var count = 0;
        // Exactly one of the four children must continue the path.
        for (var j = 0; j < 4; j++) {
            pick[level][j] * (pick[level][j] - 1) === 0;
            pick[level][j] * (branch[level][j] - current[level]) === 0;
            count += pick[level][j];
            parent[level].inputs[j] <== branch[level][j];
        }
        count === 1;
        current[level + 1] <== parent[level].out;
    }
    current[5] === root;
}

template AuthenticatedCommittee(direct) {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input context;
    signal input stakes;
    signal input capBps;
    signal input evidence;
    signal input directory;
    signal input routeRoot;

    signal input selectionBlind;
    signal input stakeBlind;
    signal input evidenceBlind;
    signal input node[10];
    signal input weight[10];
    signal input upper[10];
    signal input picked[10];
    signal input salt[10];
    signal input branch[10][5][4];
    signal input pick[10][5][4];

    component policy = CommitteePolicy();
    policy.scope <== scope;
    policy.epoch <== epoch;
    policy.selection <== selection;
    policy.context <== context;
    policy.stakes <== stakes;
    policy.capBps <== capBps;
    policy.evidence <== evidence;
    policy.selectionBlind <== selectionBlind;
    policy.stakeBlind <== stakeBlind;
    policy.evidenceBlind <== evidenceBlind;
    policy.node <== node;
    policy.weight <== weight;
    policy.upper <== upper;
    policy.picked <== picked;

    // Authenticate all ten AS unions, including members outside the quartet.
    component opening[10];
    for (var i = 0; i < 10; i++) {
        opening[i] = OpenMask(32);
        opening[i].directory <== directory;
        opening[i].node <== node[i];
        opening[i].mask <== upper[i];
        opening[i].salt <== salt[i];
        opening[i].branch <== branch[i];
        opening[i].pick <== pick[i];
        opening[i].root <== routeRoot;
    }

    // A public log can contain a signed commitment to somebody else's key.
    // Bind each opening to its signer's canonical slot, even for a bad prover.
    if (direct == 1) {
        signal input positions;
        var packed = 0;
        for (var i = 0; i < 10; i++) {
            for (var h = 0; h < 5; h++) {
                for (var j = 1; j < 4; j++) {
                    packed += pick[i][h][j] * j * (4 ** h) * (1024 ** i);
                }
            }
        }
        // Every digit is already one-hot above. The result is below 2^100.
        packed === positions;
    }
}
