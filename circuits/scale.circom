pragma circom 2.2.3;

// Experimental parameterization of the position-bound direct committee circuit.
// The original N=10,M=16,k=4,D=5 case uses exactly the original hash inputs.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// Chain fixed groups of ten with padding in the last block. N is fixed by the
// verification key. Block zero receives the original three domain parameters.
template Vector(N,tag) {
    signal input rows[N];
    signal input head[3];
    signal input commitment;
    var blocks = (N+9) \ 10;
    component hash[blocks];
    for (var b=0; b<blocks; b++) {
        hash[b] = Poseidon(14);
        hash[b].inputs[0] <== tag;
        if (b==0) {
            for (var i=0; i<3; i++) hash[b].inputs[1+i] <== head[i];
        } else {
            hash[b].inputs[1] <== hash[b-1].out;
            hash[b].inputs[2] <== b;
            hash[b].inputs[3] <== N;
        }
        for (var i=0; i<10; i++) {
            if (10*b+i < N) hash[b].inputs[4+i] <== rows[10*b+i];
            else hash[b].inputs[4+i] <== 0;
        }
    }
    hash[blocks-1].out === commitment;
}

template Scaled(N,K,M,D) {
    assert(N>=K && K>0 && K<=M && N<=4**D);
    assert(D>=1 && D<=10 && N<=1024);
    assert(M>0 && M<=1024 && (M<=128 || M%128==0));
    var limbs = (M+127) \ 128;
    var width = M \ limbs;
    var capacity = 252 \ (2*D);
    var words = (N+capacity-1) \ capacity;
    var bits = 78;
    while ((2**(bits-78))<N) bits++;
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input context;
    signal input stakes;
    signal input capBps;
    signal input evidence;
    signal input directory;
    signal input routeRoot;
    signal input positions[words];

    signal input selectionBlind;
    signal input stakeBlind;
    signal input evidenceBlind;
    signal input node[N];
    signal input weight[N];
    signal input upper[N][limbs];
    signal input picked[N];
    signal input salt[N];
    signal input branch[N][D][4];
    signal input pick[N][D][4];

    component epochBits = Num2Bits(64);
    epochBits.in <== epoch;
    component keys = Vector(N,1);
    keys.head <== [scope,epoch,selectionBlind];
    keys.rows <== node;
    keys.commitment <== selection;
    component votes = Vector(N,21);
    votes.head <== [selection,context,stakeBlind];
    votes.rows <== weight;
    votes.commitment <== stakes;
    component masks = Vector(N,5);
    masks.head <== [selection,context,evidenceBlind];
    masks.commitment <== evidence;
    component capBits = Num2Bits(14);
    capBits.in <== capBps;
    component validCap = LessEqThan(14);
    validCap.in[0] <== capBps;
    validCap.in[1] <== 10000;
    validCap.out === 1;
    component emptyNode[N];
    component sameNode[N][N];
    component maskBits[N][limbs];
    component compress[N];
    component emptyMask[N];
    component stakeBits[N];
    component zeroStake[N];
    signal mask[N];
    var total=0;
    var count=0;
    for (var i=0; i<N; i++) {
        emptyNode[i] = IsZero();
        emptyNode[i].in <== node[i];
        emptyNode[i].out === 0;
        for (var j=0; j<i; j++) {
            sameNode[i][j] = IsEqual();
            sameNode[i][j].in[0] <== node[i];
            sameNode[i][j].in[1] <== node[j];
            sameNode[i][j].out === 0;
        }
        var nonempty=0;
        for (var l=0; l<limbs; l++) {
            maskBits[i][l] = Num2Bits(width);
            maskBits[i][l].in <== upper[i][l];
            nonempty+=upper[i][l];
        }
        emptyMask[i] = IsZero();
        emptyMask[i].in <== nonempty;
        emptyMask[i].out === 0;
        if (limbs==1) mask[i] <== upper[i][0];
        else {
            compress[i] = Poseidon(limbs);
            compress[i].inputs <== upper[i];
            mask[i] <== compress[i].out;
        }
        masks.rows[i] <== mask[i];
        stakeBits[i] = Num2Bits(64);
        stakeBits[i].in <== weight[i];
        zeroStake[i] = IsZero();
        zeroStake[i].in <== weight[i];
        zeroStake[i].out === 0;
        total+=weight[i];
        picked[i]*(picked[i]-1) === 0;
        count+=picked[i];
    }
    count === K;
    signal limit <== capBps*total;
    signal exposure[M][N];
    signal active[M][N];
    component withinCap[M];
    for (var j=0; j<M; j++) {
        var exposed=0;
        var uses=0;
        for (var i=0; i<N; i++) {
            exposure[j][i] <== maskBits[i][j\width].out[j%width]*weight[i];
            active[j][i] <== maskBits[i][j\width].out[j%width]*picked[i];
            exposed+=exposure[j][i];
            uses+=active[j][i];
        }
        withinCap[j] = LessEqThan(bits);
        withinCap[j].in[0] <== 10000*exposed;
        withinCap[j].in[1] <== limit;
        withinCap[j].out === 1;
        uses*(uses-1) === 0;
    }

    component leaf[N];
    component parent[N][D];
    signal current[N][D+1];
    for (var i=0; i<N; i++) {
        leaf[i] = Poseidon(5);
        leaf[i].inputs <== [32,directory,node[i],mask[i],salt[i]];
        current[i][0] <== leaf[i].out;
        for (var h=0; h<D; h++) {
            parent[i][h] = Poseidon(4);
            var one=0;
            for (var j=0; j<4; j++) {
                pick[i][h][j]*(pick[i][h][j]-1) === 0;
                pick[i][h][j]*(branch[i][h][j]-current[i][h]) === 0;
                one+=pick[i][h][j];
                parent[i][h].inputs[j] <== branch[i][h][j];
            }
            one === 1;
            current[i][h+1] <== parent[i][h].out;
        }
        current[i][D] === routeRoot;
    }
    // Position words of at most 252 bits avoid modular wraparound.
    for (var b=0; b<words; b++) {
        var packed=0;
        for (var i=0; i<capacity && b*capacity+i<N; i++) {
            for (var h=0; h<D; h++) {
                for (var j=1; j<4; j++) {
                    packed+=pick[b*capacity+i][h][j]*j*4**(h+D*i);
                }
            }
        }
        packed === positions[b];
    }
}
