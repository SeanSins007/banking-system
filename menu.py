# menu.py
# User menu: deposit, withdraw, view balance, transactions, change username/password, close account.

# from typing import (
#     Any, 
#     # List, 
#     # Dict, 
#     Iterable)
import csv
from datetime import datetime
# import getpass

# Utilities (UI helpers)
from utils import (
    error,
    info,
    success,
    pause,
    safe_float_input,
    input_password,
    password_strength,
    warn,
)

# Password/hash helpers should come from auth (not utils) to match other modules.
from auth import hash_password, verify_password


# Storage
from storage import save_accounts


# ------------------------
# Account operation funcs
# ------------------------
def deposit_money(account, accounts):
    amt = safe_float_input("💰 Enter amount to deposit (blank to cancel): ", allow_zero=False)
    if amt is None:
        info("Deposit cancelled.")
        return
    ok, msg = account.deposit(amt)
    if ok:
        save_accounts(accounts)
        success(msg)
    else:
        error(msg)
    pause()


def withdraw_money(account, accounts):
    amt = safe_float_input("💸 Enter amount to withdraw (blank to cancel): ", allow_zero=False)
    if amt is None:
        info("Withdrawal cancelled.")
        return
    ok, msg = account.withdraw(amt)
    if ok:
        save_accounts(accounts)
        success(msg)
    else:
        error(msg)
    pause()


def show_balance(account):
    print("\n" + "-" * 40)
    print(f"Account ID : {account.account_id}")
    print(f"Username   : {account.username}")
    print(f"Balance    : {account.balance:.2f}")
    print("-" * 40)
    pause()


def view_transactions(account):
    if not getattr(account, "transactions", []):
        info("No transactions yet.")
        pause()
        return
    print("\n--- Transaction History ---")
    print(f"{'Date':<20} {'Type':<10} {'Amount':>10}  Note")
    print("-" * 60)
    for tx in reversed(account.transactions):
        ts = tx.get("timestamp", "")
        print(f"{ts:<20} {tx.get('type',''):<10} {tx.get('amount',0):>10.2f}  {tx.get('note','')}")
    pause()


def export_transactions(account):
    if not getattr(account, "transactions", []):
        info("No transactions to export.")
        pause()
        return
    fname = f"transactions_{account.account_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    try:
        with open(fname, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["tx_id", "timestamp", "type", "amount", "note"])
            for tx in account.transactions:
                writer.writerow([tx.get("tx_id"), tx.get("timestamp"), tx.get("type"), tx.get("amount"), tx.get("note","")])
        success(f"✅ Transactions exported to {fname}")
    except Exception as e:
        error(f"Failed to export transactions: {e}")
    pause()


def change_username(account, accounts):
    new_username = input("Enter new username: ").strip()
    if not new_username:
        error("Username cannot be empty.")
        return
    account.username = new_username
    save_accounts(accounts)
    success("✅ Username updated successfully.")
    pause()


def change_password(account, accounts):
    """
    Change the account password. Handles different check_password/set_password signatures.
    """
    old_pwd = input_password("Enter current password: ")
    # Try to verify password using account.check_password; support both signatures
    try:
        ok = account.check_password(old_pwd, verify_password)
    except TypeError:
        try:
            ok = account.check_password(old_pwd)
        except Exception:
            ok = False
    except Exception:
        ok = False

    if not ok:
        error("Incorrect current password.")
        return

    new_pwd = input_password("Enter new password: ")
    score, reasons = password_strength(new_pwd)
    if score < 2:
        warn("Weak password:")
        for r in reasons:
            print(" -", r)
        if input("Use anyway? (y/n): ").lower() != "y":
            return

    # Set password. Account.set_password might accept (plain, hash_func) or (plain) signatures.
    try:
        account.set_password(new_pwd, hash_password)
    except TypeError:
        # fallback if set_password only expects plain password
        account.set_password(new_pwd)
    except Exception as e:
        error(f"Failed to set new password: {e}")
        return

    save_accounts(accounts)
    success("✅ Password updated successfully.")
    pause()


def close_account(account, accounts):
    confirm = input(f"⚠️ Are you sure you want to close account {account.account_id}? (yes/no): ").strip().lower()
    if confirm != "yes":
        info("Cancelled.")
        return False

    # Support both common accounts containers:
    # - list of account objects
    # - dict mapping account_id -> account
    try:
        # If it's a dict keyed by id
        if isinstance(accounts, dict):
            if account.account_id in accounts:
                del accounts[account.account_id]
                save_accounts(accounts)
                success("✅ Account closed successfully.")
                pause()
                return True
            else:
                error("Account not found in store.")
                return False
        else:
            # treat as list-like
            for i, a in enumerate(list(accounts)):
                # compare by id attribute or dict key
                aid = getattr(a, "account_id", None) or (a.get("account_id") if isinstance(a, dict) else None)
                if aid == account.account_id:
                    try:
                        accounts.pop(i)
                    except Exception:
                        # fallback: remove by identity
                        accounts.remove(a)
                    save_accounts(accounts)
                    success("✅ Account closed successfully.")
                    pause()
                    return True
            error("Account not found in store.")
            return False
    except Exception as e:
        error(f"Failed to close account: {e}")
        return False
    
# ------------------------
# Main user menu
# ------------------------
def user_menu(account, accounts):
    """
    Main user menu. Call this after successful login.
    """
    while True:
        print("\n" + "=" * 40)
        print(f"Account Menu — {account.username} (ID: {account.account_id})")
        print("=" * 40)
        print("1. Deposit")
        print("2. Withdraw")
        print("3. View Balance")
        print("4. View Transactions")
        print("5. Export Transactions (CSV)")
        print("6. Change Username")
        print("7. Change Password")
        print("8. Close Account")
        print("9. Logout")
        choice = input("Enter choice: ").strip()

        if choice == "1":
            deposit_money(account, accounts)
        elif choice == "2":
            withdraw_money(account, accounts)
        elif choice == "3":
            show_balance(account)
        elif choice == "4":
            view_transactions(account)
        elif choice == "5":
            export_transactions(account)
        elif choice == "6":
            change_username(account, accounts)
        elif choice == "7":
            change_password(account, accounts)
        elif choice == "8":
            if close_account(account, accounts):
                return
        elif choice == "9":
            info("🔒 Logged out.")
            return
        else:
            error("Invalid choice.")
