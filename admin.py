# admin.py
"""
Admin module that creates a real admin account and saves it.

Behavior:
- Uses storage.load_accounts() / storage.save_accounts() from your project.
- If no admin account is present, prompts to create one and then saves it.
- Authenticates against the admin account using account APIs (verify_password or check_password).
- By default it saves admin to the project's accounts.json (via save_accounts()).
- If you want a separate admin.json file, set environment variable ADMIN_FILE to a filename,
  or pass extra_admin_file=True to admin_login/admin_console and it will write that file too.

Usage:
    import storage
    import admin
    accounts_raw = storage.load_accounts()
    admin.admin_login(accounts_raw)   # backward-compatible entrypoint
"""

import os
import json
from typing import Any, Dict, List, Optional, Union

from storage import load_accounts
from account import Account
from utils import input_password, password_strength, pause, info, error, success, warn, iso_now
from pathlib import Path


# Optional: filename for an extra admin file (ADMIN_FILE env var)
# Optional: filename for an extra admin file (ADMIN_FILE env var). If not set, use a sane default inside project.
_default_admin_folder = os.path.join(os.path.dirname(__file__), "data", "admin")
os.makedirs(_default_admin_folder, exist_ok=True)
# default admin file path (will be created automatically)
ADMIN_FILE = os.environ.get("ADMIN_FILE", "").strip() or os.path.join(_default_admin_folder, "admin.json")



def _normalize_accounts(raw: Union[List[Any], Dict[str, Any]]) -> Dict[str, Account]:
    """Return dict mapping account_id -> Account object (best-effort)."""
    out: Dict[str, Account] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, Account):
                out[str(getattr(v, "account_id", k))] = v
            elif isinstance(v, dict):
                try:
                    acct = Account.from_dict(v)
                    out[str(acct.account_id)] = acct
                except Exception:
                    continue
            else:
                try:
                    aid = str(v.account_id)
                    out[aid] = v
                except Exception:
                    continue
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, Account):
                out[str(item.account_id)] = item
            elif isinstance(item, dict):
                try:
                    acct = Account.from_dict(item)
                    out[str(acct.account_id)] = acct
                except Exception:
                    continue
    else:
        raise TypeError("Unsupported accounts container type")
    return out

def _load_admin_file_to_map(accounts_map: Dict[str, Account], admin_file: Optional[str]) -> None:
    """
    If admin_file exists, read it (list of account dicts) and merge/overwrite admin accounts
    into accounts_map so admin login will find them. Ensure any loaded admin entries are
    marked is_admin=True to avoid being ignored by admin checks.
    """
    if not admin_file:
        return
    try:
        p = Path(admin_file)
        if not p.exists():
            return
        with p.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            data = [data]
        for item in data:
            if not isinstance(item, dict):
                continue
            # ensure account_id fallback
            aid = str(item.get("account_id") or item.get("id") or item.get("username") or _next_account_id(accounts_map))
            item["account_id"] = aid
            # Force admin flag so merged accounts are treated as admins
            item["is_admin"] = True
            try:
                acct = Account.from_dict(item)
                # also ensure attribute is set on the Account instance (defensive)
                try:
                    setattr(acct, "is_admin", True)
                except Exception:
                    pass
                accounts_map[aid] = acct
            except Exception:
                # best-effort: ignore broken entries
                continue
    except Exception as exc:
        # non-fatal; warn if utils.warn exists
        try:
            from utils import warn
            warn(f"Could not load admin file {admin_file}: {exc}")
        except Exception:
            pass




def _persist(accounts_map: Dict[str, Account], write_extra_admin_file: bool = False, admin_file: Optional[str] = None) -> None:
    """Persist accounts_map via save_accounts; optionally write admin-only file."""
    # Convert to plain list of dicts which save_accounts expects
    af = admin_file or ADMIN_FILE
    if af:
        try:
            p = Path(af)
            p.parent.mkdir(parents=True, exist_ok=True)
            admins = []
            for a in accounts_map.values():
                if getattr(a, "is_admin", False) or getattr(a, "username", "").lower() in ("admin", "administrator", "root"):
                    try:
                        d = a.to_dict()
                    except Exception:
                        d = {
                            "account_id": getattr(a, "account_id", None),
                            "username": getattr(a, "username", None),
                        }
                    d["is_admin"] = True
                    admins.append(d)
            with p.open("w", encoding="utf-8") as f:
                json.dump(admins, f, indent=2, ensure_ascii=False)
            success(f"Admin data saved to {af}.")
        except Exception as exc:
            error(f"Failed to write admin file {af}: {exc}")

    # choose admin file path: explicit argument > ENV var > None
    af = admin_file or ADMIN_FILE
    if write_extra_admin_file and af:
        try:
            p = Path(af)
            # ensure parent folder exists
            p.parent.mkdir(parents=True, exist_ok=True)

            # Build explicit admin dicts and ensure is_admin True is present
            admins = []
            for a in accounts_map.values():
                if getattr(a, "is_admin", False) or getattr(a, "username", "").lower() in ("admin", "administrator", "root"):
                    # get dict from account, but explicitly set is_admin to True
                    try:
                        d = a.to_dict()
                    except Exception:
                        # fallback to minimal dict if to_dict fails
                        d = {
                            "account_id": getattr(a, "account_id", None),
                            "username": getattr(a, "username", None),
                        }
                    d["is_admin"] = True
                    admins.append(d)

            with p.open("w", encoding="utf-8") as f:
                json.dump(admins, f, indent=2, ensure_ascii=False)
            success(f"Admin data exported to {af}.")
        except Exception as exc:
            error(f"Failed to write admin file {af}: {exc}")



def _find_admin(accounts_map: Dict[str, Account]) -> Optional[Account]:
    """Find an admin account or return None."""
    # Prefer explicit flag
    for a in accounts_map.values():
        if getattr(a, "is_admin", False):
            return a
    # Fallback to username
    for a in accounts_map.values():
        uname = getattr(a, "username", None)
        if uname and uname.lower() in ("admin", "administrator", "root"):
            return a
    return None


def _next_account_id(accounts_map: Dict[str, Account]) -> str:
    """Generate a new numeric-ish account id based on existing ids (best-effort)."""
    max_id = 1000
    for aid in accounts_map.keys():
        try:
            n = int(aid)
            if n > max_id:
                max_id = n
        except Exception:
            continue
    return str(max_id + 1)


def _create_admin_interactive(accounts_map: Dict[str, Account]) -> Account:
    """Interactively create an admin account and add it to accounts_map, then persist."""
    print("\nNo admin account found. Create an admin now.")
    while True:
        username = input("Admin username (suggest 'admin'): ").strip()
        if not username:
            print("Username cannot be empty.")
            continue
        if any(getattr(a, "username", "").lower() == username.lower() for a in accounts_map.values()):
            print("That username already exists. Choose another.")
            continue
        break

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

    # Create Account instance. Try common constructor patterns, fallback to from_dict.
    new_acct: Optional[Account] = None
    # Attempt 1: constructor signature Account(account_id, username, ...)
    try:
        new_id = _next_account_id(accounts_map)
        # many Account constructors are Account(account_id, username, ...)
        new_acct = Account(new_id, username)
        # set defaults if the attributes exist
        if hasattr(new_acct, "balance"):
            new_acct.balance = 0.0
        if hasattr(new_acct, "created_at"):
            try:
                setattr(new_acct, "created_at", iso_now())
            except Exception:
                pass
    except Exception:
        new_acct = None

    # Attempt 2: use from_dict
    if new_acct is None:
        try:
            d = {
                "account_id": _next_account_id(accounts_map),
                "username": username,
                "balance": 0.0,
                "created_at": iso_now(),
                "is_admin": True,
                "locked": False,
                "failed_attempts": 0,
                "transactions": [],
            }
            new_acct = Account.from_dict(d)
        except Exception as exc:
            raise RuntimeError(f"Cannot create Account instance automatically: {exc}")

    # Set the password using set_password if present
    if hasattr(new_acct, "set_password") and callable(getattr(new_acct, "set_password")):
        new_acct.set_password(pwd)
    else:
        # Last resort: set a 'password' attribute (not secure)
        try:
            setattr(new_acct, "password", pwd)
        except Exception:
            raise RuntimeError("Account class does not support set_password; cannot set admin password safely")

    # Ensure admin flag
    try:
        setattr(new_acct, "is_admin", True)
    except Exception:
        pass

    accounts_map[str(new_acct.account_id)] = new_acct
    success(f"Admin account '{username}' created (id={new_acct.account_id}).")
    # Persist immediately to avoid losing admin creation
    _persist(accounts_map, write_extra_admin_file=True)
    return new_acct

def promote_user_to_admin(accounts_map: Dict[str, Account], username: str) -> Optional[Account]:
    """
    Promote an existing account (by username, case-insensitive) to admin.
    Returns the Account if promoted, or None if not found.
    """
    for a in accounts_map.values():
        if getattr(a, "username", "").lower() == username.lower():
            try:
                setattr(a, "is_admin", True)
            except Exception:
                d = a.to_dict()
                d["is_admin"] = True
                a = Account.from_dict(d)
                accounts_map[str(a.account_id)] = a
            return a
    return None

def _find_by_ident(accounts_map: Dict[str, Account], ident: str) -> Optional[Account]:
    """Return account by id or username (case-insensitive username)."""
    if not ident:
        return None
    # direct id lookup
    acct = accounts_map.get(ident)
    if acct:
        return acct
    # username lookup
    for a in accounts_map.values():
        if getattr(a, "username", "").lower() == ident.lower():
            return a
    return None


def _verify_password(acct: Account, plain: str) -> bool:
    """Try multiple verification methods on the Account object."""
    # Preferred: verify_password or check_password
    for name in ("verify_password", "check_password", "validate_password"):
        fn = getattr(acct, name, None)
        if callable(fn):
            try:
                return fn(plain)
            except Exception:
                continue
    # Fallback: check stored 'password' attribute (insecure, last resort)
    if hasattr(acct, "password"):
        try:
            return getattr(acct, "password") == plain
        except Exception:
            pass
    raise RuntimeError("Account object does not provide password verification API.")


def admin_console(accounts_raw: Union[List[Any], Dict[str, Any]], write_extra_admin_file: bool = False, admin_file: Optional[str] = None) -> None:

    """
    Main interactive admin console.

    accounts_raw: whatever storage.load_accounts() returns (list or dict).
    write_extra_admin_file: if True, writes ADMIN_FILE (if set).
    """
    accounts_map = _normalize_accounts(accounts_raw)
    # Determine admin file path: explicit argument overrides env var
    if admin_file is None:
        admin_file = ADMIN_FILE
    if admin_file:
        # make it absolute for clarity and load/merge admin entries
        admin_file = os.path.abspath(admin_file)
        _load_admin_file_to_map(accounts_map, admin_file)


    admin_acct = _find_admin(accounts_map)
    if admin_acct is None:
        # No admin found at all — create one interactively
        admin_acct = _create_admin_interactive(accounts_map)

    # Authenticate admin by username + password with up to 3 attempts.
    # User can provide either username (case-insensitive) or account id.
    for attempt in range(3):
        uname = input("Admin username: ").strip()
        if not uname:
            error("Username cannot be empty.")
            continue

        # Find account by username only (case-insensitive)
        acct = None
        for a in accounts_map.values():
            a_un = getattr(a, "username", None)
            if a_un and a_un.lower() == uname.lower():
                acct = a
                break

        if acct is None:
            error("Admin account not found.")
            # offer one more chance (counts as an attempt)
            continue

        # Make sure the found account is actually an admin
        if not (getattr(acct, "is_admin", False) or getattr(acct, "username", "").lower() in ("admin", "administrator", "root")):
            error("This account does not have admin privileges.")
            continue

        # Ask for password and verify
        pwd = input_password("Admin password: ")
        try:
            ok = _verify_password(acct, pwd)
        except Exception as exc:
            error(f"Password verification failed: {exc}")
            return

        if ok:
            success(f"Authenticated as admin ({getattr(acct,'username', 'unknown')}).")
            admin_acct = acct
            break
        else:
            error("Invalid password.")
    else:
        error("Too many failed attempts. Exiting admin console.")
        return


    # Admin menu loop
    while True:
        print("\n--- ADMIN MENU ---")
        print("1) List accounts")
        print("2) View account details")
        print("3) Unlock account")
        print("4) Reset account password")
        print("5) Adjust balance")
        print("6) Delete account")
        print("7) Promote/Demote admin status")
        print("8) Export accounts to JSON (file)")
        print("9) Import accounts from JSON (merge)")
        print("10) Save changes")
        print("11) Create new admin account")
        print("0) Exit")

        choice = input("Choice: ").strip()

        if choice == "1":
            print(f"Total accounts: {len(accounts_map)}")
            for a in accounts_map.values():
                print(f"- id={a.account_id} | username={getattr(a,'username',None)} | balance={getattr(a,'balance',0)} | admin={getattr(a,'is_admin',False)} | locked={getattr(a,'locked',False)}")
            pause()

        elif choice == "2":
            aid = input("Account ID: ").strip()
            acct = accounts_map.get(aid)
            if not acct:
                error("Account not found.")
            else:
                try:
                    d = acct.to_dict()
                    for k, v in d.items():
                        print(f"{k}: {v}")
                except Exception:
                    print(acct.__dict__)
            pause()

        elif choice == "3":
            aid = input("Account ID to unlock: ").strip()
            acct = accounts_map.get(aid)
            if not acct:
                error("Not found.")
            else:
                try:
                    setattr(acct, "locked", False)
                    setattr(acct, "failed_attempts", 0)
                except Exception:
                    d = acct.to_dict()
                    d["locked"] = False
                    d["failed_attempts"] = 0
                    acct = Account.from_dict(d)
                    accounts_map[str(acct.account_id)] = acct
                success("Unlocked.")
            pause()

        elif choice == "4":
            aid = input("Account ID to reset password: ").strip()
            acct = accounts_map.get(aid)
            if not acct:
                error("Not found.")
            else:
                newpwd = input_password("New password: ")
                confirm = input_password("Confirm new password: ")
                if newpwd != confirm:
                    error("Mismatch - aborted.")
                else:
                    if hasattr(acct, "set_password"):
                        acct.set_password(newpwd)
                    else:
                        setattr(acct, "password", newpwd)
                    try:
                        setattr(acct, "failed_attempts", 0)
                        setattr(acct, "locked", False)
                    except Exception:
                        pass
                    success("Password reset.")
            pause()

        elif choice == "5":
            aid = input("Account ID to change balance: ").strip()
            acct = accounts_map.get(aid)
            if not acct:
                error("Not found.")
            else:
                print(f"Current: {getattr(acct,'balance',0)}")
                delta_s = input("Amount to add (prefix - to withdraw): ").strip()
                try:
                    delta = float(delta_s)
                except Exception:
                    error("Invalid number.")
                    pause()
                    continue
                try:
                    acct.balance = float(getattr(acct, "balance", 0)) + delta
                except Exception:
                    d = acct.to_dict()
                    d["balance"] = float(d.get("balance", 0)) + delta
                    acct = Account.from_dict(d)
                    accounts_map[str(acct.account_id)] = acct
                # record tx
                try:
                    txs = getattr(acct, "transactions", None) or []
                    txs.append({"timestamp": iso_now(), "amount": delta, "description": "Admin adjustment"})
                    setattr(acct, "transactions", txs)
                except Exception:
                    pass
                success(f"New balance: {getattr(acct,'balance')}")
            pause()


        elif choice == "6":
            aid = input("Account ID to delete: ").strip()
            acct = accounts_map.get(aid)
            if not acct:
                error("Not found.")
            else:
                confirm = input(f"Type YES to delete {aid}: ").strip()
                if confirm == "YES":
                    del accounts_map[aid]
                    success("Deleted.")
                else:
                    info("Aborted.")
            pause()

        elif choice == "7":
            ident = input("Account ID or username to toggle admin status: ").strip()
            if not ident:
                error("No input provided.")
                pause()
                continue

            # Try lookup by id first
            acct = accounts_map.get(ident)
            if acct is None:
                # fallback to username (case-insensitive)
                for a in accounts_map.values():
                    if getattr(a, "username", "").lower() == ident.lower():
                        acct = a
                        break

            if not acct:
                error("Account not found.")
                pause()
                continue

            cur = getattr(acct, "is_admin", False)
            try:
                setattr(acct, "is_admin", not cur)
            except Exception:
                d = acct.to_dict()
                d["is_admin"] = not cur
                acct = Account.from_dict(d)
                accounts_map[str(acct.account_id)] = acct

            status = "Promoted to admin" if not cur else "Demoted from admin"
            success(f"{status}. is_admin -> {not cur}")

            # Persist immediately (and optionally write admin file)
            _persist(accounts_map, write_extra_admin_file=write_extra_admin_file or bool(ADMIN_FILE))
            pause()

        elif choice == "8":
            fn = input("Export filename (default accounts_export.json): ").strip() or "accounts_export.json"
            try:
                with open(fn, "w", encoding="utf-8") as f:
                    json.dump([a.to_dict() for a in accounts_map.values()], f, indent=2, ensure_ascii=False)
                success(f"Exported to {fn}")
            except Exception as exc:
                error(f"Export failed: {exc}")
            pause()

        elif choice == "9":
            fn = input("Import filename (JSON): ").strip()
            if not fn:
                error("No filename.")
                pause()
                continue
            try:
                with open(fn, "r", encoding="utf-8") as f:
                    data = json.load(f)
                imported = 0
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    acct = Account.from_dict(item)
                    accounts_map[str(acct.account_id)] = acct
                    imported += 1
                success(f"Imported {imported}.")
            except Exception as exc:
                error(f"Import failed: {exc}")
            pause()

        elif choice == "10":
            _persist(accounts_map, write_extra_admin_file=write_extra_admin_file or bool(ADMIN_FILE))
            pause()

        elif choice == "11":
            # Create a new admin interactively
            _create_admin_interactive(accounts_map)
            # Persist immediately so new admin isn't lost
            _persist(accounts_map, write_extra_admin_file=write_extra_admin_file or bool(ADMIN_FILE))
            pause()


        elif choice == "0":
            ans = input("Save changes before exit? (y/n): ").strip().lower()
            if ans in ("y", "yes"):
                _persist(accounts_map, write_extra_admin_file=write_extra_admin_file or bool(ADMIN_FILE))
            info("Exiting admin.")
            return

        else:
            error("Invalid choice.")
            pause()


# Backwards-compatible alias
def admin_login(accounts_raw: Union[List[Any], Dict[str, Any]], write_extra_admin_file: bool = False, admin_file: Optional[str] = None) -> None:
    return admin_console(accounts_raw, write_extra_admin_file=write_extra_admin_file, admin_file=admin_file)

