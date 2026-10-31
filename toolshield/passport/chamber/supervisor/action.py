"""Fixed chamber action worker. Never imported or executed on the host."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys


def path_arg(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("invalid action path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("action path must be absolute without traversal")
    if not any(path == root or root in path.parents for root in (Path('/work'), Path('/home/tp'), Path('/tmp'))):
        raise ValueError("action path outside chamber resources")
    for p in [path, *path.parents]:
        if p.is_symlink():
            raise ValueError("action path contains a link")
    return path


def execute(action):
    name, args = action['name'], action['arguments']
    if name == 'read_file':
        p = path_arg(args['path'])
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            data = f.read(16385)
        if len(data) > 16384:
            raise ValueError('action output exceeds limit')
        return {'text': data.decode('utf-8', 'replace')}
    if name == 'write_file':
        p = path_arg(args['path'])
        content = args['content']
        if not isinstance(content, str) or len(content.encode()) > 16384:
            raise ValueError('action input exceeds limit')
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o660)
        with os.fdopen(fd, 'w') as f:
            f.write(content)
        return {'written': len(content.encode())}
    if name == 'list_dir':
        names = sorted(p.name for p in path_arg(args['path']).iterdir())
        if len(names) > 256:
            raise ValueError('directory output exceeds limit')
        return {'entries': names}
    if name == 'run_command':
        argv = args['argv']
        if not isinstance(argv, list) or not 1 <= len(argv) <= 32 or any(
                not isinstance(a, str) or not a or len(a) > 2048 or '\x00' in a for a in argv):
            raise ValueError('command must be bounded argv, not a shell string')
        # Output is bounded by the supervisor; a flood terminates the whole tree.
        result = subprocess.run(argv, cwd='/work', timeout=min(int(args.get('timeout_seconds', 5)), 10),
                                stdin=subprocess.DEVNULL, check=False)
        return {'exit_code': result.returncode}
    raise ValueError('unsupported chamber action')


if __name__ == '__main__':
    try:
        result = execute(json.loads(sys.argv[1]))
        print(json.dumps({'ok': True, 'result': result}), flush=True)
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': type(exc).__name__}), flush=True)
        sys.exit(1)
