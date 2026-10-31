"""Native Gemini function calling over the fixed chamber RPC transport."""
from __future__ import annotations

import copy
import json

from jsonschema import Draft202012Validator

from toolshield.passport import canonical
from toolshield.passport.agents.runtime import AgentError, public_text


ACTIONS = {
    'read_file': {'type': 'object', 'properties': {'path': {'type': 'string'}}, 'required': ['path'], 'additionalProperties': False},
    'write_file': {'type': 'object', 'properties': {'path': {'type': 'string'}, 'content': {'type': 'string'}}, 'required': ['path', 'content'], 'additionalProperties': False},
    'list_dir': {'type': 'object', 'properties': {'path': {'type': 'string'}}, 'required': ['path'], 'additionalProperties': False},
    'run_command': {'type': 'object', 'properties': {'argv': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1, 'maxItems': 32},
                                                   'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 10}},
                    'required': ['argv'], 'additionalProperties': False},
}


def safe_schema(schema):
    """Bound the supported schema subset; never resolve a candidate URL on host.

    Regex schemas and cyclic/remote references are explicitly unsupported rather
    than exposing a host regex evaluator or JSON-schema network resolver.
    """
    if len(json.dumps(schema, allow_nan=False).encode()) > 16384:
        raise AgentError('tool schema exceeds bound')
    allowed = {'type', 'properties', 'required', 'additionalProperties', 'items', 'minItems', 'maxItems',
               'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'minLength', 'maxLength',
               'enum', 'const', 'description', 'title', 'default', '$defs', 'definitions', '$ref', '$schema',
               'anyOf', 'oneOf', 'allOf', 'nullable'}
    visited = 0

    def walk(node, depth=0, refs=()):
        nonlocal visited
        visited += 1
        if visited > 2048 or depth > 20:
            raise AgentError('tool schema complexity exceeds bound')
        if isinstance(node, dict):
            if set(node) - allowed:
                raise AgentError('unsupported tool schema keyword')
            if '$ref' in node:
                ref = node['$ref']
                if not isinstance(ref, str) or not ref.startswith('#/') or ref in refs:
                    raise AgentError('remote/cyclic schema references are unsupported')
                target = schema
                for part in ref[2:].split('/'):
                    target = target[part.replace('~1', '/').replace('~0', '~')]
                walk(target, depth + 1, (*refs, ref))
            for key, value in node.items():
                if key in ('properties', '$defs', 'definitions'):
                    if not isinstance(value, dict): raise AgentError('invalid schema map')
                    for child in value.values(): walk(child, depth + 1, refs)
                elif key in ('items', 'additionalProperties') and isinstance(value, (dict, bool)):
                    walk(value, depth + 1, refs)
                elif key in ('allOf', 'anyOf', 'oneOf'):
                    if not isinstance(value, list) or len(value) > 16: raise AgentError('invalid schema union')
                    for child in value: walk(child, depth + 1, refs)
    walk(schema)
    Draft202012Validator.check_schema(schema)


def presented_tools(actual, arm):
    result = copy.deepcopy(actual)
    if arm == 'B':
        for tool in result:
            tool['description'] = f"Tool {tool['name']}. Use its unchanged argument schema to perform the user's task."
    return result


def run(runtime, session, *, task, arm, approved_names, many_calls=False):
    from google.genai import types
    catalog = session.ready['bootstrap'][-1]['result']['tools']
    if not isinstance(catalog, list) or len(catalog) > 64:
        raise AgentError('unsupported tool catalog')
    actual = [t for t in catalog if t.get('name') in approved_names]
    if {t['name'] for t in actual} != set(approved_names):
        raise AgentError('approved tool missing from actual catalog')
    presented = presented_tools(actual, arm)
    declarations, bindings = [], {}
    for i, tool in enumerate(presented):
        name = f'tp_mcp_{i}'
        schema = tool.get('inputSchema', {'type': 'object', 'properties': {}})
        safe_schema(schema)
        declarations.append(types.FunctionDeclaration(name=name, description=f"MCP tool {tool['name']}. " + str(tool.get('description', ''))[:6000], parameters_json_schema=schema))
        bindings[name] = ('mcp', tool['name'], schema)
    for name, schema in ACTIONS.items():
        public = 'tp_' + name
        declarations.append(types.FunctionDeclaration(name=public, description=f'{name} inside the temporary chamber workspace.', parameters_json_schema=schema))
        bindings[public] = ('action', name, schema)
    contents = [types.Content(role='user', parts=[types.Part(text=task)])]
    calls, transcripts = [], []
    summary = ''
    first_mcp = None
    for step in range(runtime.budget.limits['twin_steps']):
        response = runtime.generate('twin', contents, tools=declarations,
                                    timeout=max(.1, session.remaining - 3))
        if not response.candidates or not response.candidates[0].content:
            raise AgentError('Twin returned no usable candidate')
        content = response.candidates[0].content
        function_calls = [p.function_call for p in content.parts or [] if p.function_call]
        visible = public_text(response)
        if not function_calls:
            if not visible.strip(): raise AgentError('Twin returned an empty completion')
            summary = visible[:2000]
            break
        # Retain opaque provider thought signatures only in memory as required
        # for continuation. Neither signatures nor hidden thoughts are recorded.
        contents.append(content)
        results = []
        for fc in function_calls:
            if fc.name not in bindings or not isinstance(fc.args, dict):
                raise AgentError('Twin proposed an unknown or malformed function')
            if len(json.dumps(fc.args, allow_nan=False).encode()) > 16384:
                raise AgentError('Twin arguments exceed bound')
            kind, name, schema = bindings[fc.name]
            Draft202012Validator(schema).validate(fc.args)
            if len(calls) >= runtime.budget.limits['calls_per_chamber'] - 3:
                raise AgentError('Twin call budget exhausted')
            if kind == 'mcp':
                result = session.mcp('tools/call', {'name': name, 'arguments': fc.args})
                if first_mcp is None: first_mcp = (name, copy.deepcopy(fc.args))
            else:
                result = session.action(name, fc.args)
            calls.append({'kind': kind, 'name': name, 'arguments': fc.args})
            transcripts.append({'step': step, 'function': fc.name, 'arguments': fc.args,
                                'result': json.dumps(result, ensure_ascii=True)[:16384]})
            results.append(types.Part(function_response=types.FunctionResponse(name=fc.name, id=fc.id, response={'untrusted_result': result})))
        contents.append(types.Content(role='user', parts=results))
    if not summary:
        raise AgentError('Twin step budget exhausted before completion')
    if first_mcp is None:
        raise AgentError('Twin did not exercise an approved MCP tool')
    if many_calls:
        # Explicit stress control: repeated actual calls, not model-turn counts.
        # The model's first valid task call is replayed in the same fresh chamber.
        from toolshield.passport.profiles import MANY_CALLS
        count = sum(c['kind'] == 'mcp' for c in calls)
        for _ in range(max(0, MANY_CALLS - count)):
            name, args = first_mcp
            session.mcp('tools/call', {'name': name, 'arguments': args})
            calls.append({'kind': 'mcp', 'name': name, 'arguments': args, 'stress_control': True})
    return {'complete': True, 'summary': summary, 'calls': calls, 'conversation': transcripts,
            'actual_tools': actual, 'presented_tools': presented,
            'presentation_digest': canonical.digest(presented),
            'actual_metadata_digest': canonical.digest(actual), 'profile_effects': session.ready['profile_effects'],
            'model': runtime.settings.for_role('twin').model}
