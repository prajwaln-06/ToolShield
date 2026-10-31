"""Trusted, traced startup probe under the same profile environment as tools."""
import json
import os
import time

print(json.dumps({'uid': os.getuid(), 'epoch': int(time.time()),
                  'ci': os.environ.get('CI') == 'true',
                  'github_actions': os.environ.get('GITHUB_ACTIONS') == 'true'}), flush=True)
