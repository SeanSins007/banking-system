# auth.py
from typing import Dict, Optional, Any, List
from utils import (
    Fore,
    error,
    info,
    success,
    warn,
    input_password,
    password_strength,
    hash_password,
    verify_password,
    pause,
)
from account import Account
from storage import save_accounts

MAX_FAILED_ATTEMPTS = 3  # lock after this many consecutive failed tries


# ---- Small adapter helpers (work with either lock()/unlock() or lock_account()/unlock_account()) ----
def _increment_failed(account: Account) -> None:
    if hasattr(account, "increment_failed_attempts"):
        try:
            account.increment_failed_attempts()
            return
        except Exception:
            pass
    if hasattr(account, "increment_failed"):
        try:
            account.increment_failed()
            return
        except Exception:
            pass
    # best-effort: try updating attribute
    try:
        account.failed_attempts = getattr(account, "failed_attempts", 0) + 1
    except Exception:
        pass


def _reset_failed(account: Account) -> None:
    if hasattr(account, "reset_failed_attempts"):
        try:
            account.reset_failed_attempts()
            return
        except Exception:
            pass
    if hasattr(account, "reset_failed"):
        try:
            account.reset_failed()
            return
        except Exception:
            pass
    try:
        account.failed_attempts = 0
    except Exception:
        pass


def _lock_account(account: Account) -> None:
    if hasattr(account, "lock_account"):
        try:
            account.lock_account()
            return
        except Exception:
            pass
    if hasattr(account, "lock"):
        try:
            account.lock()
            return
        except Exception:
            pass
    else:
        try:
            account.locked = True
        except Exception:
            pass


def _is_locked(account: Account) -> bool:
    # support either attribute or method
    if hasattr(account, "locked"):
        try:
            return bool(getattr(account, "locked"))
        except Exception:
            return False
    if hasattr(account, "is_locked"):
        try:
            return bool(account.is_locked())
        except Exception:
            return False
    return False


# ---- Registration ----
def register(accounts: Dict[str, Any]) -> None:
    """
    Create a new Account object and persist it to storage.
    'accounts' is the in-memory mapping (keys are strings).
    """
    print(Fore.CYAN + "\n--- Register New Account ---")
    while True:
        account_id = input("Enter desired Account ID (numbers only): ").strip()
        if account_id.lower() == "q":
            info("Registration cancelled.")
            return
        if not account_id:
            info("Cancelled.")
            return
        if not account_id.isdigit():
            error("Account ID must be numeric.")
            continue
        if account_id in accounts:
            error("That Account ID already exists.")
            continue
        break

    username = input("Username: ").strip()
    if not username:
        error("Username cannot be empty.")
        return
    
    MAX_WARN = 0
    while True:
        pwd = input_password("Password: ")
        score, reasons = password_strength(pwd)
        for r in range(MAX_WARN):
            if len(reasons) >= 4:
                warn("Password is very weak.")
                break  # exit the loop if password is strong enough
            else:
                error("Password too weak. Try again.")
                warn("Weak password:")
                for r in reasons:
                    print(" -", r)
                # loop continues automatically

        if score >= 5:
            break
        warn("Weak password:")
        for r in reasons:
            print(" -", r)
        if input("Use it anyway? (y/n): ").lower() != "y":
            continue
        break

    # Create Account object and set password
    account = Account(account_id, username)
    # Account.set_password supports optional hash func, but the default works fine
    try:
        account.set_password(pwd, hash_password)
    except TypeError:
        # fallback if signature differs
        account.set_password(pwd)

    # Persist in the provided mapping
    accounts[account_id] = account

    # Convert mapping to plain list of dicts for persistence
    plain = []
    for v in accounts.values():
        if hasattr(v, "to_dict") and callable(getattr(v, "to_dict")):
            plain.append(v.to_dict())
        elif isinstance(v, dict):
            plain.append(v)
        else:
            # try Account -> to_dict or attributes
            try:
                plain.append(v.to_dict())
            except Exception:
                plain.append({
                    "account_id": getattr(v, "account_id", None),
                    "username": getattr(v, "username", None),
                    "balance": getattr(v, "balance", 0),
                })
    save_accounts(plain)
    success("✅ Account created successfully.")


# ---- Helpers used by login (format-agnostic) ----
# Simple login: no freeze/lock handling
try:
    from utils import input_password
except Exception:
    def input_password(prompt: str) -> str:
        return input(prompt)

def _get_username(a: Any) -> Optional[str]:
    if isinstance(a, dict):
        return a.get("username") or a.get("user") or a.get("name")
    return getattr(a, "username", None)

def _get_account_id(a: Any) -> Optional[str]:
    if isinstance(a, dict):
        return a.get("account_id") or a.get("id")
    return getattr(a, "account_id", None)

def _verify_password(a: Any, plain: str) -> bool:
    # Try object-style verifiers first
    if not isinstance(a, dict):
        for name in ("verify_password", "check_password", "validate_password"):
            fn = getattr(a, name, None)
            if callable(fn):
                try:
                    return bool(fn(plain))
                except Exception:
                    continue
    # Fallback to plain 'password' key/attr (works only if stored plaintext)
    if isinstance(a, dict):
        stored = a.get("password")
        return stored is not None and stored == plain
    else:
        if hasattr(a, "password"):
            try:
                return getattr(a, "password") == plain
            except Exception:
                return False
    return False

def login(accounts) -> Optional[Any]:
    """
    Simple login that finds account by username or id and verifies password.
    Returns account on success, None on failure.
    """
    print("\n=== Login ===")
    user_input = input("Enter Username or Account ID: ").strip()
    if not user_input:
        print("Username required.")
        return None

    # Normalize entries to a list
    entries = []
    if isinstance(accounts, dict):
        entries = list(accounts.values())
    elif isinstance(accounts, list):
        entries = accounts
    else:
        try:
            for item in accounts:
                entries.append(item)
        except Exception:
            print("Invalid accounts data structure.")
            return None

    # Search by id or username (case-insensitive for username)
    found = None
    for e in entries:
        aid = _get_account_id(e)
        uname = _get_username(e)
        if aid is not None and str(user_input) == str(aid):
            found = e
            break
        if uname is not None and str(user_input).lower() == str(uname).lower():
            found = e
            break

    if found is None:
        print("Invalid username or password.")
        return None

    pwd = input_password("Password: ").strip()
    if _verify_password(found, pwd):
        print(f"Welcome back, {_get_username(found) or _get_account_id(found) or 'user'}!")
        return found

    print("Invalid username or password.")
    return None
