"""Expose bounded shard failure locations without publishing raw runner output."""

import json
from pathlib import Path
import re
import sys


SAFE_NAME = re.compile(r'[A-Za-z0-9_./-]{1,160}\Z')
PHASES = {
    'prepare', 'envtest-tool', 'envtest-assets', 'modules', 'fixtures',
    'test-image', 'test-shard', 'restore-cache',
}


def locations(directory):
    names = set()
    for filename in ('list-events.jsonl', 'go-events.jsonl'):
        log = directory / filename
        if not log.is_file():
            continue
        with log.open(encoding='utf-8', errors='replace') as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event, dict) or event.get('Action') not in ('fail', 'build-fail'):
                    continue
                package = event.get('Package') or event.get('ImportPath')
                test = event.get('Test', '')
                if not isinstance(package, str) or not isinstance(test, str):
                    continue
                if SAFE_NAME.fullmatch(package) and (not test or SAFE_NAME.fullmatch(test)):
                    names.add((package, test))
    return sorted(names, key=lambda pair: (not pair[1], pair))[:8]


def main():
    directory, shard, phase, status = sys.argv[1:]
    if shard not in tuple('012345678') or phase not in PHASES or not re.fullmatch(r'[0-9]{1,3}', status):
        raise ValueError('unexpected CI failure classification input')
    print(f'::error title=Autoscaling Linux shard failure::shard={shard} phase={phase} exit={status}')
    for package, test in locations(Path(directory)):
        scope = f'{package} {test}'.strip()
        print(f'::error title=Autoscaling Go failure::{scope}')


if __name__ == '__main__':
    main()
