# auth_compat.py
"""
Compatibility wrapper for different auth.verify_password signatures.
Supports:
 - verify_password(plain, stored_hash)
 - verify_password(stored_hash, plain)
 - verify_password(plain, salt_hex, hash_hex)
 - verify_password(hash_hex, salt_hex, plain)
It will also accept stored credential formats like:
 - a single string (hash)
 - a dict-like with keys 'salt_hex' and 'hash_hex'
 - an object with attributes salt_hex/hash_hex
"""

import inspect
from typing import Any, Optional, Tuple

# Import underlying verify_password (may have different signature)
from auth import verify_password as _verify_password

def _get_sig_param_names(func) -> Tuple[str, ...]:
    try:
        sig = inspect.signature(func)
        return tuple(sig.parameters.keys())
    except Exception:
        return ()

def _normalize_stored(stored: Any) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Normalize stored credential into (maybe_hash, maybe_salt, maybe_hash2).
    We return:
      - stored_str: a single-string hash (or None)
      - salt_hex: string if available (or None)
      - hash_hex: string if available (or None)
    """
    if stored is None:
        return (None, None, None)
    # If it's dict-like with keys
    if isinstance(stored, dict):
        salt = stored.get("salt_hex") or stored.get("salt") or stored.get("salt_hex")
        h = stored.get("hash_hex") or stored.get("hash") or stored.get("pwd_hash") or stored.get("password_hash")
        # also keep raw combined if present
        raw = stored.get("password_hash") or stored.get("hash_hex") or None
        return (raw, salt, h)
    # If it has attributes
    try:
        salt = getattr(stored, "salt_hex", None) or getattr(stored, "salt", None)
        h = getattr(stored, "hash_hex", None) or getattr(stored, "hash", None) or getattr(stored, "password_hash", None)
        if salt or h:
            return (None, salt, h)
    except Exception:
        pass
    # If it's a plain string, treat as raw hash
    if isinstance(stored, str):
        return (stored, None, None)
    # fallback: repr as raw
    try:
        s = str(stored)
        return (s, None, None)
    except Exception:
        return (None, None, None)


def verify_password_flexible(plain: str, stored: Any) -> bool:
    """
    Flexible verifier: given plain text and stored credentials (string or dict-like),
    call underlying auth.verify_password in the correct order/signature.

    Returns True/False. On unexpected internal errors, returns False (safe for login flows).
    """
    if plain is None:
        return False

    param_names = _get_sig_param_names(_verify_password)
    stored_str, salt_hex, hash_hex = _normalize_stored(stored)

    last_exc = None

    def try_call(*args):
        nonlocal last_exc
        try:
            return _verify_password(*args)
        except TypeError as e:
            # wrong arg types/counts -> try next possibility
            last_exc = e
            return None
        except Exception as e:
            # other errors from underlying function: capture and stop trying this order
            last_exc = e
            return None

    # Unknown signature: try safe common orders
    if not param_names:
        # try best-effort combos
        if stored_str is not None:
            res = try_call(plain, stored_str)
            if res is not None:
                return bool(res)
            res = try_call(stored_str, plain)
            if res is not None:
                return bool(res)
        if salt_hex is not None and hash_hex is not None:
            res = try_call(plain, salt_hex, hash_hex)
            if res is not None:
                return bool(res)
        # final fallback
        return False

    # 1-arg
    if len(param_names) == 1:
        res = try_call(plain)
        if res is not None:
            return bool(res)
        return False

    # 2-arg
    if len(param_names) == 2:
        p0, p1 = param_names[0].lower(), param_names[1].lower()
        # prefer (plain, hash) unless signature suggests hash first
        if "hash" in p0 or "hex" in p0:
            # try (hash, plain) then (plain, hash)
            if hash_hex is not None:
                res = try_call(hash_hex, plain)
                if res is not None:
                    return bool(res)
            if stored_str is not None:
                res = try_call(stored_str, plain)
                if res is not None:
                    return bool(res)
            if stored_str is not None:
                res = try_call(plain, stored_str)
                if res is not None:
                    return bool(res)
        else:
            # try (plain, hash)
            if stored_str is not None:
                res = try_call(plain, stored_str)
                if res is not None:
                    return bool(res)
            if hash_hex is not None:
                res = try_call(plain, hash_hex)
                if res is not None:
                    return bool(res)
            # try reversed
            if stored_str is not None:
                res = try_call(stored_str, plain)
                if res is not None:
                    return bool(res)
        return False

    # 3+ args: try common (plain, salt, hash) first
    if len(param_names) >= 3:
        p0, p1, p2 = param_names[0].lower(), param_names[1].lower(), param_names[2].lower()
        # common case: (plain, salt, hash)
        if ("salt" in p1) and ("hash" in p2 or "hex" in p2):
            if salt_hex is not None and hash_hex is not None:
                res = try_call(plain, salt_hex, hash_hex)
                if res is not None:
                    return bool(res)
        # try (hash, salt, plain)
        if ("hash" in p0 or "hex" in p0) and ("salt" in p1):
            if salt_hex is not None and hash_hex is not None:
                res = try_call(hash_hex, salt_hex, plain)
                if res is not None:
                    return bool(res)
        # last-ditch try variants if we have stored_str
        if stored_str is not None:
            res = try_call(plain, None, stored_str)
            if res is not None:
                return bool(res)
        if salt_hex is not None and hash_hex is not None:
            res = try_call(plain, salt_hex, hash_hex)
            if res is not None:
                return bool(res)
        return False

    # fallback
    return False
