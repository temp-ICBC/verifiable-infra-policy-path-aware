pragma circom 2.2.3;

include "circomlib/circuits/comparators.circom";

// Private index into the ordered ten-member selection authenticated by the caller.
template SelectedAsAt() {
    signal input slot;
    signal input selectedAs[10];
    signal output asn;
    component equal[10];
    signal term[10];
    var matched = 0;
    var sum = 0;
    for (var i = 0; i < 10; i++) {
        equal[i] = IsEqual();
        equal[i].in[0] <== i;
        equal[i].in[1] <== slot;
        term[i] <== equal[i].out * selectedAs[i];
        matched += equal[i].out;
        sum += term[i];
    }
    matched === 1;
    asn <== sum;
}

// Prefix of 2..8 distinct, nonzero 48-bit AS numbers followed by zeros.
template SimpleLeg() {
    signal input path[8];
    signal input length;
    signal input sourceAs;
    signal input destinationAs;
    signal output active[9];

    component bits[8];
    component zero[8];
    component equal[8][8];
    for (var i = 0; i < 8; i++) {
        bits[i] = Num2Bits(48);
        bits[i].in <== path[i];
        zero[i] = IsZero();
        zero[i].in <== path[i];
        active[i] <== 1 - zero[i].out;
    }
    active[8] <== 0;
    active[0] === 1;
    active[1] === 1;
    path[0] === sourceAs;
    var used = 0;
    var last = 0;
    signal finalAs[8];
    for (var i = 0; i < 8; i++) {
        active[i+1] * (1 - active[i]) === 0;
        used += active[i];
        finalAs[i] <== path[i] * (active[i] - active[i+1]);
        last += finalAs[i];
        for (var j = i+1; j < 8; j++) {
            equal[i][j] = IsEqual();
            equal[i][j].in[0] <== path[i];
            equal[i][j].in[1] <== path[j];
            // Two padding zeros may compare equal.
            active[i] * equal[i][j].out === 0;
        }
    }
    length === used;
    destinationAs === last;
}

template TransitOverlap() {
    signal input selectedAs[10];
    signal input src[2];
    signal input dst[2];
    signal input length[2];
    signal input path[2][8];
    component asBits[10];
    component zeroAs[10];
    for (var n = 0; n < 10; n++) {
        asBits[n] = Num2Bits(48);
        asBits[n].in <== selectedAs[n];
        zeroAs[n] = IsZero();
        zeroAs[n].in <== selectedAs[n];
        zeroAs[n].out === 0;
    }
    component source[2];
    component destination[2];
    component leg[2];
    for (var l = 0; l < 2; l++) {
        source[l] = SelectedAsAt();
        destination[l] = SelectedAsAt();
        source[l].slot <== src[l];
        destination[l].slot <== dst[l];
        for (var n = 0; n < 10; n++) {
            source[l].selectedAs[n] <== selectedAs[n];
            destination[l].selectedAs[n] <== selectedAs[n];
        }
        leg[l] = SimpleLeg();
        leg[l].sourceAs <== source[l].asn;
        leg[l].destinationAs <== destination[l].asn;
        leg[l].length <== length[l];
        for (var i = 0; i < 8; i++) {
            leg[l].path[i] <== path[l][i];
        }
    }
    component samePair = IsEqual();
    samePair.in[0] <== src[0] + 10 * dst[0];
    samePair.in[1] <== src[1] + 10 * dst[1];
    samePair.out === 0;

    component sameAs[6][6];
    signal inFirst[6][6];
    signal inBoth[6][6];
    var overlap = 0;
    for (var i = 0; i < 6; i++) {
        for (var j = 0; j < 6; j++) {
            sameAs[i][j] = IsEqual();
            sameAs[i][j].in[0] <== path[0][i+1];
            sameAs[i][j].in[1] <== path[1][j+1];
            // Index i+1 is interior precisely when i+2 remains active.
            inFirst[i][j] <== sameAs[i][j].out * leg[0].active[i+2];
            inBoth[i][j] <== inFirst[i][j] * leg[1].active[j+2];
            overlap += inBoth[i][j];
        }
    }
    // Both authentic normalized paths are simple, so one matching pair
    // represents one shared interior AS. The only accepted counts are 0 and 1.
    overlap * (overlap - 1) === 0;
}
