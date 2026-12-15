"""Compare one positive certificate, one decision and eight exact decisions.

Circuit generation and witness checks only. The first-draw circuit stays unchanged.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
BASE = (ROOT / 'first-draw.circom').read_text()
RECORDED = ROOT.parent / 'committee' / 'recorded' / 'positive-counts.json'
START = '// Each pair'
END = 'ok <== exists.out * bounded.out;'
MAIN = '= First(8, 10, 16);'
BOUND = 'assert(M >= 1 && M <= 128);'
PRIVATE = 'signal input salt[N];'
WRAPPER = 'template First('
PUBLIC = 'component main {public [directory, capBps, node, leaf, weight]}'
for marker in (START, END, MAIN, BOUND, PRIVATE, WRAPPER, PUBLIC):
    if BASE.count(marker) != 1:
        raise ValueError('first-draw source changed')

# Only a passing statement can carry a private qualifying quartet. The exact
# decision shares all row-opening and cap code with this positive certificate.
POSITIVE = """
    signal active[M][N];
    var chosen = 0;
    for (var i = 0; i < N; i++) {
        picked[i] * (picked[i]-1) === 0;
        chosen += picked[i];
    }
    chosen === 4;
    for (var j = 0; j < M; j++) {
        var uses = 0;
        for (var i = 0; i < N; i++) {
            active[j][i] <== picked[i] * bits[i].out[j];
            uses += active[j][i];
        }
        uses * (uses-1) === 0;
    }
    bounded.out === 1;
    ok <== bounded.out;
"""


def source(variant, labels):
    # The field is larger than 2^248. Masks stay within one field element.
    src = BASE.replace(BOUND, 'assert(M >= 1 && M <= 248);')
    if variant == 'election':
        return src.replace(MAIN, f'= First(8, 10, {labels});')
    src = src[:src.index(WRAPPER)] + f'{PUBLIC} = Decision(10, {labels});\n'
    if variant == 'positive':
        src = src.replace(PRIVATE, PRIVATE + '\n    signal input picked[N];')
        src = src[:src.index(START)] + POSITIVE + src[src.index(END) + len(END):]
    return src


def compile_case(work, lib, variant, labels):
    dest = work / f'{variant}-{labels}'
    dest.mkdir()
    (dest / 'trial.circom').write_text(source(variant, labels))
    output = subprocess.check_output([os.getenv("CIRCOM", "circom"), 'trial.circom',
                                      '-l', lib, '--O2', '--r1cs', '--wasm'], cwd=dest, text=True)

    def number(label):
        return int(re.search(r'^' + label + r': (\d+)', output, re.MULTILINE)[1])

    draws = 8 if variant == 'election' else 1
    constraints = number('non-linear constraints') + number('linear constraints')
    if number('public inputs') != 2 + draws*10*3 or number('public outputs') != 1:
        raise ValueError('wrong public dimensions')
    if labels == 16 and variant != 'positive' and constraints != draws*5774-1:
        raise ValueError('unexpected exact decision cost')
    return dict(variant=variant, draws=draws, seats=10, labels=labels, constraints=constraints,
                inputs=number('public inputs'), outputs=number('public outputs'))


def run():
    lib = subprocess.check_output(['node', '-p',
        'require("path").dirname(require("path").dirname(require.resolve("circomlib")))'],
        text=True, cwd=ROOT).strip()
    counts = []
    with tempfile.TemporaryDirectory() as work:
        for labels in (16, 172):
            for variant in ('positive', 'exact', 'election'):
                counts.append(compile_case(Path(work), lib, variant, labels))
            subprocess.run(['node', str(ROOT/'positive-counts.cjs'), str(labels)],
                           cwd=work, check=True)
    return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', help='compare to recorded counts')
    args = parser.parse_args()
    result = run()
    if args.verify and result != json.loads(RECORDED.read_bytes()):
        raise ValueError('compiled counts differ')
    print(json.dumps(result, indent=2))
