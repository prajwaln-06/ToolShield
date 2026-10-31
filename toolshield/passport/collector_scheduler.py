"""Two cross-process examination slots in the protected operator registry.

No time-based stale takeover: a crashed owner leaves a visible lease and new
work fails closed until the operator verifies cleanup and removes that lease.
"""
import json
import os
from pathlib import Path
import time
from uuid import uuid4
from contextlib import contextmanager

from toolshield.passport.agents.budget import BudgetExceeded


@contextmanager
def slot(paths, remaining):
    paths.validate_protected()
    root = paths.registry / 'examination-slots'
    from toolshield.passport.intake import _no_link_ancestors
    _no_link_ancestors(root, 'Scheduler slots')
    root.mkdir(parents=True, exist_ok=True)
    token = uuid4().hex
    claimed = None
    while claimed is None:
        if remaining() <= 0:
            raise BudgetExceeded('waiting for global chamber slot exhausted deadline')
        for index in range(2):
            path = root / f'{index}.lease'
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'w') as f: json.dump({'pid': os.getpid(), 'token': token}, f)
                claimed = path
                break
            except FileExistsError:
                continue
        if claimed is None: time.sleep(.05)
    try:
        yield
    finally:
        _no_link_ancestors(claimed, 'Owned scheduler slot')
        if json.loads(claimed.read_text()).get('token') == token:
            claimed.unlink()
