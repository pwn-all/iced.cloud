"""Report time to a verified download, keeping separate runs and failures visible."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import median

DEFAULT = Path(__file__).resolve().parents[2] / 'docs/architecture/p2p-dec15.csv'


def summarize(path):
    groups = defaultdict(list)
    seen = set()
    with path.open(encoding='utf-8', newline='') as stream:
        for row in csv.DictReader(stream):
            run = row['run']
            if run in seen:
                raise ValueError(f'Duplicate attempt {run}')
            seen.add(run)
            key = tuple(row[k] for k in ('profile', 'phase', 'app', 'build', 'bytes'))
            if row['outcome'] != 'verified':
                groups[key].append(None)
                continue
            if row['profile'].startswith('turn') and row['ice_path'] != 'turn_tcp':
                raise ValueError(f'Missing TURN TCP evidence for {run}')
            elapsed = int(row['to_save_ms'])
            stages = ('link_ms', 'handoff_ms', 'receiver_setup_ms', 'receiver_to_save_ms')
            if elapsed <= 0 or sum(int(row[k]) for k in stages) != elapsed:
                raise ValueError(f'Inconsistent timings for {run}')
            groups[key].append(elapsed)

    for key, times in groups.items():
        valid = [t for t in times if t is not None]
        seconds = median(valid) / 1000 if valid else None
        rate = int(key[-1]) / (1024 ** 2 * seconds) if seconds else None
        yield (*key, len(valid), len(times), f'{seconds:.4f}' if seconds else '',
               f'{rate:.3f}' if rate else '')


if __name__ == '__main__':
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path, nargs='?', default=DEFAULT)
    output = csv.writer(sys.stdout, lineterminator='\n')
    output.writerow(('profile', 'phase', 'app', 'build', 'bytes', 'verified', 'attempts',
                     'median_seconds', 'mib_per_second_at_median'))
    output.writerows(summarize(parser.parse_args().csv))
