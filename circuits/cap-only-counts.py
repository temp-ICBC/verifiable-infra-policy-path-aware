"""Measure the first-draw circuit without its quartet condition. No key setup or proving."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
BASE = (ROOT / 'first-draw.circom').read_text()
LIB = subprocess.check_output(['node', '-p',
    'require("path").dirname(require("path").dirname(require.resolve("circomlib")))'],
    text=True, cwd=ROOT).strip()
START = '// Each pair'
END = 'ok <== exists.out * bounded.out;'
MAIN = '= First(8, 10, 16);'
if any(BASE.count(marker) != 1 for marker in (START, END, MAIN)):
    raise ValueError('first-draw source changed')
CAP = BASE[:BASE.index(START)] + 'ok <== bounded.out;' + BASE[BASE.index(END) + len(END):]


def number(output, label):
    return int(re.search(r'^' + label + r': (\d+)', output, re.MULTILINE)[1])


counts = []
with tempfile.TemporaryDirectory() as work:
    for seats in (10, 25, 50):
        src = Path(work) / 'profile.circom'
        src.write_text(CAP.replace(MAIN, f'= First(8, {seats}, 16);'))
        output = subprocess.check_output([os.getenv("CIRCOM", "circom"), src, '-l', LIB,
                                          '--O2', '--r1cs', '-o', work], text=True)
        fields = number(output, 'public inputs')
        assert fields == 2 + 8 * seats * 3 and number(output, 'public outputs') == 1
        counts.append(dict(draws=8, seats=seats, labels=16,
                           constraints=number(output, 'non-linear constraints') +
                                       number(output, 'linear constraints'),
                           inputs=fields, outputs=1))
print(json.dumps(counts, indent=2))
