"""Who may talk to the emulated lock: only the paired keypad, one connection at a time."""

import re

_PATH_ADDR = re.compile(r"/dev_((?:[0-9A-Fa-f]{2}_){5}[0-9A-Fa-f]{2})$")


def addr_from_path(path: str | None) -> str | None:
    """'/org/bluez/hci0/dev_B0_E9_FE_AA_BB_CC' -> 'B0:E9:FE:AA:BB:CC'."""
    if not path:
        return None
    m = _PATH_ADDR.search(path)
    return m.group(1).replace("_", ":").upper() if m else None


class ConnectionGuard:
    """Admits the allowed peer (or any peer if none is set) and only one at a time."""

    def __init__(self, allowed: str | None = None):
        self.allowed = allowed.upper() if allowed else None
        self.current: str | None = None

    def admit(self, addr: str | None) -> bool:
        if addr is None:
            return False
        addr = addr.upper()
        if self.allowed and addr != self.allowed:
            return False
        if self.current is not None and self.current != addr:
            return False
        self.current = addr
        return True

    def release(self, addr: str | None) -> bool:
        """True if `addr` was the admitted connection (and is now gone)."""
        if addr is not None and self.current == addr.upper():
            self.current = None
            return True
        return False

    def accepts_write(self, addr: str | None) -> bool:
        if self.current is None:
            return False
        return addr is None or addr.upper() == self.current
