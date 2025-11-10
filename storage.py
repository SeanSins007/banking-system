import json
import os
from typing import Any, Dict, List, Union

# --- New: define data folder and file ---
DATA_FOLDER = os.path.join(os.path.dirname(__file__), "data", "accounts")
os.makedirs(DATA_FOLDER, exist_ok=True)  # ensure folder exists
STORAGE_FILE = os.path.join(DATA_FOLDER, "account.json")  # file inside data folder

def _serialize(obj: Any) -> Any:
    """Convert objects to plain dicts for JSON."""
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if hasattr(obj, "__dict__"):
        return obj.__dict__
    return obj


def save_accounts(accounts: Union[List[Any], Dict[str, Any]]) -> None:
    """Save account data (list or dict) to account.json inside data folder."""
    data: Any

    if isinstance(accounts, dict):
        data = {k: _serialize(v) for k, v in accounts.items()}
    else:
        data = [_serialize(a) for a in accounts]

    tmp_file = STORAGE_FILE + ".tmp"

    # make sure folder exists (extra safety)
    os.makedirs(os.path.dirname(STORAGE_FILE), exist_ok=True)

    with open(tmp_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)

    os.replace(tmp_file, STORAGE_FILE)


def load_accounts() -> List[Dict[str, Any]]:
    """Load account data as a list of dicts from account.json."""
    if not os.path.exists(STORAGE_FILE):
        return []
    with open(STORAGE_FILE, "r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError:
            return []
    if isinstance(data, dict):
        return list(data.values())
    return data


def load_accounts_as_dict() -> Dict[str, Dict[str, Any]]:
    """Load account data as dict keyed by account_id."""
    accounts = load_accounts()
    result = {}
    for a in accounts:
        aid = a.get("account_id") or a.get("id")
        if aid:
            result[str(aid)] = a
    return result
