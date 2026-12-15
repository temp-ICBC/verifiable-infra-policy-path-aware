pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// The verifier replays the draws. For each seat it supplies its signer's
// public identifier, authenticated leaf and positive uint64 coefficient.
// Thus opening a public row needs no private Merkle path or selector index.
template Decision(N, M) {
    assert(N >= 4 && N <= 100);
    assert(M >= 1 && M <= 128);
    var quartets = N*(N-1)*(N-2)*(N-3)\24;
    var boundBits = 78;
    for (var power=1; power<N; power*=2) {
        boundBits++;
    }
    signal input directory;
    signal input capBps;
    signal input node[N];
    signal input leaf[N];
    signal input weight[N];
    signal input mask[N];
    signal input salt[N];
    signal output ok;
    component hash[N];
    component bits[N];
    component empty[N];
    var total = 0;
    for (var i = 0; i < N; i++) {
        bits[i] = Num2Bits(M);
        bits[i].in <== mask[i];
        empty[i] = IsZero();
        empty[i].in <== mask[i];
        empty[i].out === 0;
        hash[i] = Poseidon(5);
        hash[i].inputs[0] <== 32;
        hash[i].inputs[1] <== directory;
        hash[i].inputs[2] <== node[i];
        hash[i].inputs[3] <== mask[i];
        hash[i].inputs[4] <== salt[i];
        hash[i].out === leaf[i];
        total += weight[i];
    }
    signal limit <== total * capBps;
    signal exposure[M][N];
    component over[M];
    var count = 0;
    for (var j = 0; j < M; j++) {
        var load = 0;
        for (var i = 0; i < N; i++) {
            exposure[j][i] <== weight[i] * bits[i].out[j];
            load += exposure[j][i];
        }
        over[j] = LessThan(boundBits);
        over[j].in[0] <== limit;
        over[j].in[1] <== 10000 * load;
        count += over[j].out;
    }
    component bounded = IsZero();
    bounded.in <== count;

    // Each pair contributes an integer in [0,M]. A quartet's sum is in
    // [0,6M], so a zero field sum really means six disjoint pairs.
    signal common[N*(N-1)\2][M];
    var pairs[N][N];
    var p = 0;
    for (var a = 0; a < N; a++) {
        for (var b = a+1; b < N; b++) {
            var collisions = 0;
            for (var j = 0; j < M; j++) {
                common[p][j] <== bits[a].out[j] * bits[b].out[j];
                collisions += common[p][j];
            }
            pairs[a][b] = collisions;
            p++;
        }
    }
    // A field has no zero divisors. The product detects existence without
    // exposing the quartet, counting solutions or trusting a rejection bit.
    signal product[quartets+1];
    product[0] <== 1;
    var q = 0;
    for (var a = 0; a < N-3; a++) {
        for (var b = a+1; b < N-2; b++) {
            for (var c = b+1; c < N-1; c++) {
                for (var d = c+1; d < N; d++) {
                    product[q+1] <== product[q] * (pairs[a][b] + pairs[a][c] +
                        pairs[a][d] + pairs[b][c] + pairs[b][d] + pairs[c][d]);
                    q++;
                }
            }
        }
    }
    component exists = IsZero();
    exists.in <== product[quartets];
    ok <== exists.out * bounded.out;
}

template First(B, N, M) {
    signal input directory;
    signal input capBps;
    signal input node[B][N];
    signal input leaf[B][N];
    signal input weight[B][N];
    signal input mask[B][N];
    signal input salt[B][N];
    signal output first;
    signal next[B+1];
    component attempt[B];
    next[B] <== 0;
    for (var t = B-1; t >= 0; t--) {
        attempt[t] = Decision(N, M);
        attempt[t].directory <== directory;
        attempt[t].capBps <== capBps;
        for (var i = 0; i < N; i++) {
            attempt[t].node[i] <== node[t][i];
            attempt[t].leaf[i] <== leaf[t][i];
            attempt[t].weight[i] <== weight[t][i];
            attempt[t].mask[i] <== mask[t][i];
            attempt[t].salt[i] <== salt[t][i];
        }
        next[t] <== next[t+1] + attempt[t].ok * (t+1-next[t+1]);
    }
    first <== next[0];
}

component main {public [directory, capBps, node, leaf, weight]} = First(8, 10, 16);
