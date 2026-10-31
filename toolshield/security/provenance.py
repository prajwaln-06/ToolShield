"""Observable correlations only: never infer hidden model reasoning."""
import hashlib
import json


def digest(value) -> str:
    encoded = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def correlation(parent_id: str | None, request_id: str) -> dict:
    return {"parent_event_id": parent_id, "request_id": request_id, "relationship": "observed_sequence", "semantic_causation_proven": False}
