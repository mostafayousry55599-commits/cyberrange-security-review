





from __future__ import annotations

import json
import os
from datetime import datetime, timezone

DEFAULT_PATH = "security_agent/false_positives.json"


def load(path: str = DEFAULT_PATH) -> dict:
    if not os.path.exists(path):
        return {"entries": {}}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        
        
        return {"entries": {}}


def save(store: dict, path: str = DEFAULT_PATH) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(store, fh, indent=2, sort_keys=True)


def is_known_false_positive(fingerprint: str, store: dict) -> dict | None:
    return store.get("entries", {}).get(fingerprint)


def mark_false_positive(fingerprint: str, approved_by: str, reason: str,
                         scope: str = "exact-match", path: str = DEFAULT_PATH) -> dict:





    store = load(path)
    store.setdefault("entries", {})[fingerprint] = {
        "approved_by": approved_by,
        "reason": reason,
        "scope": scope,
        "approved_at": datetime.now(timezone.utc).isoformat(),
    }
    save(store, path)
    return store
