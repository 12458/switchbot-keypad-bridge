from skbridge.guard import ConnectionGuard, addr_from_path

KEYPAD = "B0:E9:FE:AA:BB:CC"


def test_addr_from_path():
    assert addr_from_path("/org/bluez/hci0/dev_b0_e9_fe_aa_bb_cc") == KEYPAD
    assert addr_from_path("/org/bluez/hci0") is None
    assert addr_from_path(None) is None


def test_only_the_allowed_address_is_admitted():
    g = ConnectionGuard(KEYPAD.lower())
    assert not g.admit("11:22:33:44:55:66")
    assert g.admit(KEYPAD)
    assert g.current == KEYPAD


def test_second_connection_is_refused_while_one_is_active():
    g = ConnectionGuard(None)
    assert g.admit("AA:AA:AA:AA:AA:AA")
    assert not g.admit("BB:BB:BB:BB:BB:BB")
    assert g.release("BB:BB:BB:BB:BB:BB") is False  # the refused one is not "current"
    assert g.current == "AA:AA:AA:AA:AA:AA"
    assert g.release("AA:AA:AA:AA:AA:AA") is True
    assert g.admit("BB:BB:BB:BB:BB:BB")


def test_writes_only_from_the_admitted_connection():
    g = ConnectionGuard(KEYPAD)
    assert not g.accepts_write(KEYPAD)  # nothing admitted yet
    g.admit(KEYPAD)
    assert g.accepts_write(KEYPAD)
    assert not g.accepts_write("11:22:33:44:55:66")
    g.release(KEYPAD)
    assert not g.accepts_write(KEYPAD)
