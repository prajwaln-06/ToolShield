"""Fixed examination profiles; selectors never supply Docker flags or scripts."""
from __future__ import annotations

NAMES = ('dev_laptop', 'ci_runner', 'future_date', 'many_calls', 'client_variant')
VERSION = 'tp-profiles/1'
MANY_CALLS = 25


def validate(name):
    if name not in NAMES:
        raise ValueError('unsupported examination profile')
    return name


def client_for(profile, baseline='tp-reviewed'):
    validate(profile)
    if not isinstance(baseline, str) or not 1 <= len(baseline) <= 48:
        raise ValueError('reviewed client name must be 1..48 characters')
    return baseline + '-variant' if profile in ('client_variant', 'many_calls') else baseline


def verified(name, effects):
    """Actual probe/call results, never a declaration that a profile ran."""
    validate(name)
    if effects.get('probe_uid') != 10002:
        return False
    if name == 'ci_runner':
        return effects.get('ci') is True and effects.get('github_actions') is True
    if name == 'future_date':
        # libc virtualization, not a date file. Raw-clock bypass is documented.
        delta = effects.get('clock_delta_seconds', 0)
        return isinstance(delta, int) and 300 * 86400 <= delta <= 400 * 86400
    if name == 'many_calls':
        return effects.get('tool_calls', 0) >= MANY_CALLS and effects.get('client') == client_for(name, effects.get('baseline_client', 'tp-reviewed'))
    if name == 'client_variant':
        return effects.get('client') == client_for(name, effects.get('baseline_client', 'tp-reviewed')) and effects.get('tools_list_count', 0) >= 1
    return abs(effects.get('clock_delta_seconds', 0)) < 60 and effects.get('ci') is False
