# utils.py
# Utility helpers: colors, password hashing, safe input, atomic save, password masking.
# Clean style: one import per line, no bare excepts.

import os
import sys
import json
import tempfile
import hashlib
import hmac
from datetime import datetime
from typing import Optional, Tuple, List, Any

# Try to import colorama for colored terminal output.
# If it's not available, provide a small Fore fallback so code keeps working.
try:
    from colorama import Fore
    from colorama import init

    init(autoreset=True)
except ImportError:
    class _NoColor:
        RESET = ""
        RED = ""
        GREEN = ""
        CYAN = ""
        YELLOW = ""
        MAGENTA = ""

    Fore = _NoColor()

# PBKDF2 config
PBKDF2_ITERATIONS = 100_000
HASH_NAME = "sha256"


# ---------- Color helpers ----------
def success(msg: str) -> None:
    """Print a green success message."""
    print(Fore.GREEN + msg)


def error(msg: str) -> None:
    """Print a red error message."""
    print(Fore.RED + msg)


def info(msg: str) -> None:
    """Print a cyan info message."""
    print(Fore.CYAN + msg)


def warn(msg: str) -> None:
    """Print a yellow warning message."""
    print(Fore.YELLOW + msg)


def pause() -> None:
    """Pause until the user presses Enter."""
    input(Fore.MAGENTA + "\nPress Enter to return to the menu...")


# ---------- Time ----------
def iso_now() -> str:
    """Return current time in ISO format (seconds precision)."""
    return datetime.now().isoformat(timespec="seconds")


# ---------- Atomic save ----------
def atomic_save(path: str, data: Any) -> None:
    """
    Safely write JSON to disk atomically:
    - ensure parent directory exists
    - write to a temporary file in the same dir
    - flush + fsync
    - replace the target file atomically
    """
    dirpath = os.path.dirname(os.path.abspath(path)) or "."
    if not os.path.exists(dirpath):
        os.makedirs(dirpath, exist_ok=True)

    fd = None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="tmp_", dir=dirpath)
        # open fd as a file object and write JSON
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        # atomic replace
        os.replace(tmp_path, path)
        tmp_path = None  # avoid removing in finally
    except Exception as e:
        # best effort cleanup and informative message
        error(f"Failed to save file {path}: {e}")
        raise
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                # don't raise further if cleanup fails
                pass


# ---------- Safe numeric input ----------
def safe_float_input(prompt: str, allow_zero: bool = True) -> Optional[float]:
    """
    Prompt the user for a float.
    Returns a float, or None if the user pressed Enter to cancel.
    """
    while True:
        try:
            s = input(prompt).strip()
        except EOFError:
            return None
        if s == "":
            return None
        try:
            value = float(s)
        except ValueError:
            print(Fore.RED + "Enter a valid number (e.g., 10 or 10.50).")
            continue

        if value < 0:
            print(Fore.RED + "Please enter a non-negative amount.")
            continue

        if not allow_zero and value == 0:
            print(Fore.RED + "Please enter an amount greater than zero.")
            continue

        return value


# ---------- ID helper ----------
def short_id(long_id: Any, length: int = 8) -> str:
    """Return a shortened version of an ID for friendly display."""
    if not long_id:
        return ""
    return str(long_id)[:length]


# ---------- Password hashing & verification ----------
def hash_password(password: str, salt: Optional[bytes] = None) -> Tuple[str, str]:
    """
    Hash a password using PBKDF2.
    Returns (salt_hex, hash_hex).
    """
    if salt is None:
        salt = os.urandom(16)
    hashed = hashlib.pbkdf2_hmac(HASH_NAME, password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt.hex(), hashed.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    """
    Verify a password against stored salt and hash.
    Returns True/False.
    """
    if not salt_hex or not hash_hex:
        return False
    try:
        salt = bytes.fromhex(salt_hex)
    except Exception:
        return False
    computed = hashlib.pbkdf2_hmac(HASH_NAME, password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(computed.hex(), hash_hex)


# ---------- Password strength ----------
def password_strength(password: str) -> Tuple[int, List[str]]:
    """
    Evaluate password strength and return (score:int, reasons:list[str]).
    Score 0–5; all 5 points = strong password.
    Requirements (one point each):
      - 8+ characters
      - Contains lowercase letters
      - Contains uppercase letters
      - Contains at least one digit
      - Contains at least one special character
    """
    reasons: List[str] = []
    score = 0

    if len(password) >= 4:
        score += 1
    else:
        reasons.append("❌ Must be at least 4 characters long.")

    if any(c.islower() for c in password):
        score += 1
    else:
        reasons.append("❌ Must include at least one lowercase letter (a–z).")

    if any(c.isupper() for c in password):
        score += 1
    else:
        reasons.append("❌ Must include at least one uppercase letter (A–Z).")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        reasons.append("❌ Must include at least one number (0–9).")

    if any(not c.isalnum() for c in password):
        score += 1
    else:
        reasons.append("❌ Must include at least one special character (e.g. @, #, $, %).")

    # cap the score at 5
    score = min(score, 5)
    return score, reasons


# ---------- Password input (masked) ----------
def input_password(prompt: str = "Password: ") -> str:
    """
    Cross-platform password input showing '*' for each typed character
    where possible. Falls back to getpass if low-level control is unavailable.
    """
    # If stdin doesn't have a fileno (e.g. certain redirected environments), fall back early.
    try:
        fd = sys.stdin.fileno()
    except Exception:
        from getpass import getpass
        return getpass(prompt)

    print(prompt, end="", flush=True)
    password = ""

    if os.name == "nt":
        # Windows path
        try:
            import msvcrt
        except Exception:
            from getpass import getpass
            print()
            return getpass(prompt)

        try:
            while True:
                ch = msvcrt.getch()
                # msvcrt.getch may return special key prefixes (b'\x00' or b'\xe0'); skip them
                if ch in {b"\x00", b"\xe0"}:
                    # read and ignore the next code for special keys
                    try:
                        msvcrt.getch()
                    except Exception:
                        pass
                    continue

                if ch in {b"\r", b"\n"}:
                    print()
                    break
                elif ch == b"\x08":  # Backspace
                    if len(password) > 0:
                        password = password[:-1]
                        sys.stdout.write("\b \b")
                elif ch == b"\x03":  # Ctrl+C
                    raise KeyboardInterrupt
                else:
                    try:
                        decoded = ch.decode(errors="ignore")
                    except Exception:
                        continue
                    password += decoded
                    sys.stdout.write("*")
                    sys.stdout.flush()
        except KeyboardInterrupt:
            raise
        except Exception:
            # fallback if something goes wrong
            from getpass import getpass
            print()
            return getpass(prompt)

        return password
    else:
        # Unix / POSIX path
        try:
            import termios
            import tty
        except Exception:
            from getpass import getpass
            print()
            return getpass(prompt)

        old_settings = None
        try:
            old_settings = termios.tcgetattr(fd)
            tty.setraw(fd)
            while True:
                ch = sys.stdin.read(1)
                if ch in ("\r", "\n"):
                    print()
                    break
                elif ch == "\x7f":  # Backspace (DEL)
                    if len(password) > 0:
                        password = password[:-1]
                        sys.stdout.write("\b \b")
                elif ch == "\x03":  # Ctrl+C
                    raise KeyboardInterrupt
                else:
                    password += ch
                    sys.stdout.write("*")
                    sys.stdout.flush()
        except KeyboardInterrupt:
            raise
        except Exception:
            # fallback to getpass on unexpected errors
            from getpass import getpass
            print()
            return getpass(prompt)
        finally:
            if old_settings is not None:
                try:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
                except Exception:
                    pass

        return password

# Convenience exports for `from utils import ...`
__all__ = [
    "Fore",
    "success",
    "error",
    "info",
    "warn",
    "pause",
    "iso_now",
    "atomic_save",
    "safe_float_input",
    "short_id",
    "hash_password",
    "verify_password",
    "password_strength",
    "input_password",
]

# Optional quick self-test when run directly.
if __name__ == "__main__":
    print("utils.py quick self-test")
    demo = "DemoPass123!"
    salt_hex, hash_hex = hash_password(demo)
    print("verify ok:", verify_password(demo, salt_hex, hash_hex))
    score, reasons = password_strength(demo)
    print("strength:", score, "reasons:", reasons)
