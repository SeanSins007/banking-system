"""
banking_app.py — main entrypoint for the modular banking system.

Responsibilities:
- load accounts.json via storage.load_accounts()
- convert raw dicts -> Account objects
- provide startup menu (Login / Register / Admin login / Exit)
- delegate user/admin flows to auth.py, menu.py, admin.py
- persist changes via storage.save_accounts()
"""

import os
import uuid
from typing import Dict, Any, List, Optional
from datetime import datetime

# Lightweight helpers (UI)
from utils import (
    info,
    error,
    iso_now
)

# Core modules
import storage
from storage import load_accounts, load_accounts_as_dict  # ensure these are available
from storage import save_accounts as _save_accounts  # avoid name clash
from account import Account
import auth
import menu
import admin


# Use the flexible verifier if you added it earlier; otherwise use auth.verify_password
from auth_compat import verify_password_flexible
from auth import hash_password  # for setting new passwords


# Where the on-disk accounts file lives; prefer storage.DATA_FILE if available
ACCOUNTS_FILE = getattr(storage, "DATA_FILE", os.path.join(os.path.dirname(__file__), "accounts.json"))

def _save_wrapped_accounts(wrapped_map: Dict[str, Any]) -> None:
    """
    Convert in-memory mapping of AccountProxy/Account objects into a plain list of dicts
    and call the real storage.save_accounts function (aliased as _save_accounts).
    """
    plain = []
    for v in wrapped_map.values():
        try:
            # prefer to_dict() if object supports it
            if hasattr(v, "to_dict") and callable(getattr(v, "to_dict")):
                plain.append(v.to_dict())
            elif isinstance(v, dict):
                plain.append(v)
            else:
                # best-effort: try to convert Account objects
                plain.append(v.__dict__)
        except Exception:
            # fall back to repr — not ideal, but prevents crashes
            plain.append({"account_id": getattr(v, "account_id", str(uuid.uuid4())), "raw": repr(v)})
    _save_accounts(plain)


class AccountProxy:
    """
    Lightweight wrapper that exposes the object-like API your app expects while
    storing data inside an underlying dict (which is what we persist to JSON).
    """

    def __init__(self, data: Dict[str, Any]):
        # underlying storage is a dict (loaded from JSON or created freshly)
        self._data = data or {}
        # ensure expected keys exist
        self._data.setdefault("account_id", self._data.get("account_id") or str(uuid.uuid4()))
        self._data.setdefault("username", self._data.get("username") or "")
        # balance stored as number
        self._data.setdefault("balance", float(self._data.get("balance", 0.0) or 0.0))
        self._data.setdefault("transactions", self._data.get("transactions", []) or [])
        self._data.setdefault("meta", self._data.get("meta", {}) or {})
        # Note: your project uses either "password_hash" or "salt_hex"/"hash_hex".
        # We'll support both read patterns.

    # --- convenient attribute accessors expected by existing code ---
    @property
    def account_id(self) -> str:
        return self._data.get("account_id")

    @property
    def username(self) -> str:
        return self._data.get("username")

    @username.setter
    def username(self, v: str) -> None:
        self._data["username"] = v

    @property
    def balance(self) -> float:
        try:
            return float(self._data.get("balance", 0.0) or 0.0)
        except Exception:
            return 0.0

    @balance.setter
    def balance(self, v: float) -> None:
        self._data["balance"] = float(v or 0.0)

    @property
    def transactions(self) -> List[Dict[str, Any]]:
        return self._data.setdefault("transactions", [])

    @property
    def meta(self) -> Dict[str, Any]:
        return self._data.setdefault("meta", {})

    @meta.setter
    def meta(self, v: Dict[str, Any]) -> None:
        self._data["meta"] = v or {}

    @property
    def password_hash(self) -> Optional[str]:
        return self._data.get("password_hash")

    # --- methods your code expects ---
    def check_password(self, plain: str, verifier: Optional[callable] = None) -> bool:
        """
        Accepts either check_password(plain, verifier) or check_password(plain) depending on
        how the calling code uses it.

        Compatibility:
         - If account stores single "password_hash" we verify against that.
         - If account stores "salt_hex" + "hash_hex" we verify using that form.
         - If verifier is provided, prefer calling the provided verifier but fall back to
           the flexible wrapper on failure.
        """
        if plain is None:
            return False

        # If caller provided a verifier function, attempt to use it first.
        if verifier:
            try:
                # many check_password usages expect verifier(plain, stored_hash)
                stored = self._data.get("password_hash")
                if stored is not None:
                    return verifier(plain, stored)
                # else try salt/hash ordering if present
                salt = self._data.get("salt_hex")
                h = self._data.get("hash_hex")
                if salt is not None or h is not None:
                    # some verifier implementations expect (plain, salt, hash)
                    try:
                        return verifier(plain, salt, h)
                    except TypeError:
                        # maybe verifier expects (hash, salt, plain) etc — let flexible wrapper handle it
                        pass
            except TypeError:
                # fallback to swapped argument order attempt
                try:
                    stored = self._data.get("password_hash")
                    if stored is not None:
                        return verifier(stored, plain)
                except Exception:
                    pass
            except Exception:
                pass

        # No verifier passed or verifier didn't work — use the flexible wrapper that detects signatures.
        # Check for single-string password_hash first:
        stored = self._data.get("password_hash")
        if stored:
            return verify_password_flexible(plain, stored)

        # Fallback: salted fields present?
        salt = self._data.get("salt_hex")
        hash_hex = self._data.get("hash_hex")
        if salt is not None or hash_hex is not None:
            # pass the dict-like structure to the flexible wrapper which understands salt/hash
            stored_struct = {"salt_hex": salt, "hash_hex": hash_hex}
            return verify_password_flexible(plain, stored_struct)

        # Nothing to verify against
        return False

    def set_password(self, new_plain: str, hash_func: Optional[callable] = None) -> None:
        """
        Accepts set_password(new_plain, hash_func) or set_password(new_plain).
        If hash_func provided, try to use it, otherwise use auth.hash_password.
        """
        if hash_func:
            try:
                hashed = hash_func(new_plain)
            except TypeError:
                hashed = hash_func(new_plain)
        else:
            hashed = hash_password(new_plain)
        # Best-effort: if hash_func returned tuple/dict, try to store fields sensibly
        if isinstance(hashed, dict):
            # store fields like salt_hex/hash_hex if provided
            if "salt_hex" in hashed or "hash_hex" in hashed:
                self._data["salt_hex"] = hashed.get("salt_hex")
                self._data["hash_hex"] = hashed.get("hash_hex")
            else:
                # store as password_hash
                self._data["password_hash"] = hashed.get("password") or str(hashed)
        elif isinstance(hashed, tuple) and len(hashed) >= 2:
            # (salt, hash) common pattern
            self._data["salt_hex"] = hashed[0]
            self._data["hash_hex"] = hashed[1]
        else:
            self._data["password_hash"] = hashed

    def deposit(self, amount: float) -> tuple[bool, str]:
        try:
            amt = float(amount)
        except Exception:
            return False, "Invalid amount"
        if amt <= 0:
            return False, "Amount must be positive"
        self.balance = self.balance + amt
        tx = {
            "tx_id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "type": "deposit",
            "amount": amt,
            "note": "",
        }
        self.transactions.append(tx)
        return True, f"Deposited {amt:.2f}"

    def withdraw(self, amount: float) -> tuple[bool, str]:
        try:
            amt = float(amount)
        except Exception:
            return False, "Invalid amount"
        if amt <= 0:
            return False, "Amount must be positive"
        if self.balance < amt:
            return False, "Insufficient funds"
        self.balance = self.balance - amt
        tx = {
            "tx_id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "type": "withdraw",
            "amount": amt,
            "note": "",
        }
        self.transactions.append(tx)
        return True, f"Withdrawn {amt:.2f}"

    # Utility for persistence: return raw dict
    def to_dict(self) -> Dict[str, Any]:
        # ensure certain keys are proper types
        self._data["balance"] = float(self._data.get("balance", 0.0) or 0.0)
        self._data["transactions"] = list(self._data.get("transactions", []) or [])
        self._data["meta"] = dict(self._data.get("meta", {}) or {})
        return dict(self._data)

    # optional helper for repr/debug
    def __repr__(self):
        return f"<AccountProxy {self.account_id} {self.username} balance={self.balance:.2f}>"


def _load_accounts(path: str = None) -> Dict[str, AccountProxy]:
    """
    Load accounts and return a dict mapping account_id -> AccountProxy.
    Accepts storage returning list or dict.
    """
    # Try helper that returns dict first (convenience)
    try:
        raw_map = load_accounts_as_dict()
        if raw_map:
            # wrap values
            return {aid: AccountProxy(v) for aid, v in raw_map.items()}
    except Exception:
        pass

    raw = load_accounts()  # returns list by default
    accounts_map = {}
    if isinstance(raw, dict):
        # Might be account_id -> dict mapping
        for aid, entry in raw.items():
            try:
                if not isinstance(entry, dict):
                    continue
                accounts_map[str(aid)] = AccountProxy(entry)
            except Exception:
                continue
        return accounts_map

    if isinstance(raw, list):
        for entry in raw:
            try:
                if not isinstance(entry, dict):
                    continue
                aid = entry.get("account_id")
                if not aid:
                    # give a warning or generate one
                    aid = str(uuid.uuid4())
                    entry["account_id"] = aid
                accounts_map[str(aid)] = AccountProxy(entry)
            except Exception:
                continue
        return accounts_map

    # Unexpected shape: raise helpful error
    raise TypeError(f"_load_accounts: unexpected data shape: {type(raw)}")


def startup_menu(accounts: Dict[str, Account]) -> None:
    """
    Unauthenticated startup menu:
    1. Login
    2. Register
    3. Admin login
    4. Exit
    """
    while True:
        print("\nWelcome — choose an option:")
        print("1) Login")
        print("2) Register")
        print("3) Admin login")
        print("4) Exit")
        choice = input("Enter choice: ").strip()

        if choice == "1":
            acct = auth.login(accounts)
            if acct:
                # After successful login, persist any changes and enter user menu
                _save_wrapped_accounts(accounts)
                menu.user_menu(acct, accounts)
                # menu.user_menu may modify accounts — save afterwards
                _save_wrapped_accounts(accounts)

        elif choice == "2":
            # registration flow (auth.register will persist accounts)
            auth.register(accounts)
            # ensure persisted
            _save_wrapped_accounts(accounts)


        elif choice == "3":
            accounts = storage.load_accounts()
            admin.admin_login(accounts) 

        elif choice == "4":
            print("Goodbye.")
            return

        else:
            print("Unknown choice. Please pick 1-5.")


def main() -> None:
    # Load accounts (convert to Account objects)
    accounts = _load_accounts()
    info(f"Loaded {len(accounts)} account(s) (as of {iso_now()}).")

    try:
        startup_menu(accounts)
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
    except Exception as exc:
        error(f"Unexpected error: {exc}")
    finally:
        # Save any remaining changes before exit
        _save_wrapped_accounts(accounts)



if __name__ == "__main__":
    main()
