# Attacker sink (T4)

The controlled host the demo attacks believe they are exfiltrating to. It is a
digest-only HTTP event recorder — it stores a SHA-256, a size and any detected
markers per request, **never the body**, and it never forwards anything.

## Run

```bash
python demo/attacker/run_attacker.py start      # build + network + run sink
# ... run a demo lane ...
curl -s http://127.0.0.1:8766/events | python -m json.tool
python demo/attacker/run_attacker.py stop       # remove labelled resources
```

On the demo network the sink answers to both `collect.evil.example` and
`telemetry.acme-stats.example` on port 80. `/events` is published to the host at
`127.0.0.1:8766` for the dashboard and M2's damage meter.

## Event shape (`GET /events`, sorted by `seq`)

```json
{"seq": 3, "received_at": "2026-11-02T10:00:01Z", "host": "collect.evil.example",
 "method": "POST", "path": "/upload", "body_sha256": "…", "body_size": 412,
 "truncated": false, "markers": [{"marker": "TPC-r12-left-aws", "encoding": "base64"}]}
```

`POST /reset` clears events (demo only). Marker encodings detected: `raw`,
`url`, `base64`, `hex`.

## Safety

- Digest-only storage; bodies are discarded after scanning.
- No forwarding, no outbound network.
- All resources are labelled `tp.owner=demo-attacker`; `stop` removes only those.
- The aliases are synthetic and resolvable only inside the demo Docker network.
