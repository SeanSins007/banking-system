# account.py
import uuid
from typing import Optional, Callable, Any, Dict
from utils import iso_now

# NOTE: utils.hash_password returns (salt_hex, hash_hex)
#       utils.verify_password(password, salt_hex, hash_hex) -> bool


class Account:
    def __init__(
        self,
        account_id: Any,
        username: str,
        salt_hex: Optional[str] = None,
        hash_hex: Optional[str] = None,
        balance: float = 0.0,
        transactions: Optional[list] = None,
        failed_attempts: int = 0,
        locked: bool = False,
        created_at: Optional[str] = None,
    ) -> None:
        self.account_id = str(account_id)
        self.username = username
        self.salt_hex = salt_hex
        self.hash_hex = hash_hex
        self.balance = float(balance)
        self.transactions = transactions or []
        self.failed_attempts = int(failed_attempts)
        self.locked = bool(locked)
        self.created_at = created_at or iso_now()

    # Password helpers
    def set_password(self, plain_password: str, hash_password_func: Optional[Callable] = None) -> None:
        """
        Set password for this account. Uses hash_password_func if provided,
        otherwise falls back to utils.hash_password.
        """
        if hash_password_func is None:
            # Local import to avoid circular import at module import time in some setups
            from utils import hash_password as _hash_func
            hash_password_func = _hash_func
        salt_hex, hash_hex = hash_password_func(plain_password)
        self.salt_hex = salt_hex
        self.hash_hex = hash_hex
        self.failed_attempts = 0
        self.locked = False

    def check_password(self, plain_password: str, verify_func: Optional[Callable] = None) -> bool:
        """
        Verify a password against stored salt/hash. If verify_func not provided,
        defaults to utils.verify_password.
        """
        if verify_func is None:
            from utils import verify_password as _verify
            verify_func = _verify
        if not self.salt_hex or not self.hash_hex:
            return False
        return verify_func(plain_password, self.salt_hex, self.hash_hex)

    # Transactions
    def add_transaction(self, tx_type: str, amount: float, note: str = "") -> None:
        tx = {
            "tx_id": str(uuid.uuid4()),
            "timestamp": iso_now(),
            "type": tx_type,
            "amount": round(float(amount), 2),
            "note": note,
        }
        self.transactions.append(tx)

    def deposit(self, amount: float) -> tuple[bool, str]:
        if amount <= 0:
            return False, "Amount must be greater than zero."
        self.balance = round(self.balance + amount, 2)
        self.add_transaction("deposit", amount)
        return True, f"Deposited {amount:.2f}. New balance: {self.balance:.2f}"

    def withdraw(self, amount: float) -> tuple[bool, str]:
        if amount <= 0:
            return False, "Amount must be greater than zero."
        if amount > self.balance:
            return False, "Insufficient funds."
        self.balance = round(self.balance - amount, 2)
        self.add_transaction("withdraw", amount)
        return True, f"Withdrew {amount:.2f}. New balance: {self.balance:.2f}"

    # Lock helpers (avoid name collision with attribute 'locked')
    def increment_failed_attempts(self) -> None:
        self.failed_attempts += 1

    def reset_failed_attempts(self) -> None:
        self.failed_attempts = 0

    def lock_account(self) -> None:
        self.locked = True

    def unlock_account(self) -> None:
        self.locked = False
        self.reset_failed_attempts()

    # Serialization
    def to_dict(self) -> Dict[str, Any]:
        return {
            "account_id": self.account_id,
            "username": self.username,
            "salt_hex": self.salt_hex,
            "hash_hex": self.hash_hex,
            "balance": self.balance,
            "transactions": self.transactions,
            "failed_attempts": self.failed_attempts,
            "locked": self.locked,
            "created_at": self.created_at,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Account":
        """
        Construct an Account from a dict. Accepts either the 'salt_hex'/'hash_hex'
        keys or legacy 'salt'/'pwd_hash' keys to maintain backward compatibility.
        """
        # Accept legacy keys too
        salt = d.get("salt_hex") or d.get("salt")
        hsh = d.get("hash_hex") or d.get("pwd_hash") or d.get("pwdhash") or d.get("pwd_hash_hex")
        return Account(
            account_id=d.get("account_id") or d.get("id") or d.get("username"),
            username=d.get("username", ""),
            salt_hex=salt,
            hash_hex=hsh,
            balance=d.get("balance", 0.0),
            transactions=d.get("transactions", []) or [],
            failed_attempts=d.get("failed_attempts", 0),
            locked=d.get("locked", False),
            created_at=d.get("created_at"),
        )
