"""Summarize direct_matrix.sh results: one line per transfer.

Usage: python3 -I direct_summary.py RESULTS_DIR/*.json

bulkMbit covers the first to the last new chunk, e2eMbit runs from the
approval click to the download. drops is the change of the sender queue's
drop counter during the transfer (from the .q sampler).
"""
import json
import os
import sys

for path in sys.argv[1:]:
    try:
        with open(path) as f:
            run = json.load(f)
    except (OSError, ValueError) as err:
        print(path, 'unreadable', err)
        continue
    size = run.get('bytes') or 0
    bulk = run.get('bulk')
    approval = run.get('fromApproval')
    drops = ''
    queue = path[:-5] + '.q'
    if os.path.exists(queue):
        with open(queue) as f:
            counts = [int(p[1]) for p in (line.split() for line in f) if len(p) >= 2 and p[1].isdigit()]
        if counts:
            drops = str(counts[-1] - counts[0])
    print(
        os.path.basename(path)[:-5],
        'ok' if run.get('ok') and run.get('verified') else 'FAIL',
        'bulkMbit=%.1f' % (size * 8 / (bulk * 1000)) if bulk else 'bulk=?',
        'e2eMbit=%.1f' % (size * 8 / (approval * 1000)) if approval else '',
        'approval=%s first=%s bulk=%s tail=%s' % (approval, run.get('toFirst'), bulk, run.get('tail')),
        'dup=%s' % run.get('duplicateBytes'), 'drops=%s' % drops,
    )
