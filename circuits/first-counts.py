"""Compile the fixed-quartet decision for several draw budgets and dimensions."""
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
counts = []
settings = [(b, 10, 16) for b in (1, 2, 4, 8, 16)] + [
    (8, 10, 64), (8, 10, 128), (8, 16, 16), (8, 25, 16)]
with tempfile.TemporaryDirectory() as work:
    for attempts, seats, labels in settings:
        src = Path(work) / 'profile.circom'
        src.write_text(BASE.replace('= First(8, 10, 16);', f'= First({attempts}, {seats}, {labels});'))
        output = subprocess.check_output([os.getenv("CIRCOM","circom"), src, '-l', LIB,
                                          '--O2', '--r1cs', '-o', work], text=True)
        def number(label):
            return int(re.search(r'^'+label+r': (\d+)', output, re.MULTILINE)[1])
        fields = number('public inputs')
        assert fields == 2 + attempts*seats*3
        counts.append(dict(draws=attempts, seats=seats, labels=labels,
                           constraints=number('non-linear constraints')+number('linear constraints'),
                           inputs=fields, outputs=number('public outputs')))
print(json.dumps(counts, indent=2))
