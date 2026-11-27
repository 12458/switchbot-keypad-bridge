"""skbridge: `pair` links the keypad, `run` emulates the lock and prints events."""

import argparse
import asyncio
import logging
import time

from . import pair as pairmod
from .peripheral import Peripheral
from .protocol import SLOT_ORIGINAL, SLOT_VISION, SWITCHBOT_OUI, CommandType
from .session import Action, LockSession
from .state import KeypadState, respond


def ts() -> str:
    return time.strftime("%H:%M:%S")


async def run(args) -> None:
    st = pairmod.load_state()
    slot = SLOT_VISION if st.get("family") == "vision" else SLOT_ORIGINAL
    session = LockSession(bytes.fromhex(st["shared_key"]), expected_slot=slot)
    loop = asyncio.get_running_loop()
    expiry: list[asyncio.TimerHandle] = []
    auth_failure_streak = 0
    state = KeypadState()
    periph: Peripheral

    def on_write(frame: bytes) -> None:
        nonlocal auth_failure_streak
        if periph.in_backoff():
            return
        action = session.process_frame(frame)
        if action is Action.SEND_IV:
            periph.notify(session.iv_response)
            return
        if action is Action.AUTH_FAILED:
            auth_failure_streak += 1
            backoff_s = min(60.0, 2.0 * (2 ** min(auth_failure_streak - 1, 5)))
            for handle in expiry:
                handle.cancel()
            expiry.clear()
            periph.set_backoff(backoff_s)
            periph.disconnect_current()
            print(f"[{ts()}] GCM auth failed (streak={auth_failure_streak}); "
                  f"disconnected peer and backing off {backoff_s:g}s")
            return
        if action is not Action.COMMAND:
            return
        auth_failure_streak = 0
        cmd = session.command
        if cmd.type is CommandType.LOCK:
            print(f"[{ts()}] LOCK")
        elif cmd.type is CommandType.UNLOCK:
            print(f"[{ts()}] UNLOCK method={cmd.method.label} index={cmd.credential_index}")
        elif cmd.type is CommandType.DOORBELL:
            print(f"[{ts()}] DOORBELL")
        reply = session.encrypt_response(session.header, respond(cmd, state))
        if reply:
            periph.notify(reply)

    def expire_iv() -> None:
        session.reset()
        print(f"[{ts()}] session IV discarded ({args.iv_grace:g}s after disconnect)")

    def on_connection(up: bool) -> None:
        print(f"[{ts()}] device {'connected' if up else 'disconnected'}")
        for handle in expiry:
            handle.cancel()
        expiry.clear()
        if up:
            session.reset_transport()
        elif args.iv_grace >= 0:
            # The keypad asks for a fresh IV on every connection, so an IV that
            # outlives its connection is only an opening for replay/forgery.
            expiry.append(loop.call_later(args.iv_grace, expire_iv))

    def on_paired(up: bool) -> None:
        print(f"[{ts()}] device {'paired (bonded)' if up else 'unpaired'}")

    periph = Peripheral(on_write, on_connection, args.adapter,
                        require_bonding=args.require_bonding, on_paired=on_paired,
                        initiate_pairing=args.initiate_pairing,
                        allowed_address=None if args.allow_any_device else st["keypad_mac"])
    await periph.start()
    addr = await periph.address()
    if bytes.fromhex(addr.replace(":", ""))[:3] != SWITCHBOT_OUI:
        print(f"warning: adapter address {addr} is not in SwitchBot's B0:E9:FE range "
              "(Keypad Vision ignores such devices); see README")
    if addr.upper() != st["bridge_mac"].upper():
        print(f"warning: keypad was paired to {st['bridge_mac']} but adapter is {addr}; re-pair")
    mode = ("bonding REQUIRED + we initiate pairing" if args.initiate_pairing
            else "bonding REQUIRED" if args.require_bonding else "no bonding")
    print(f"[{ts()}] bridge up at {addr} ({mode}); waiting for keypad (ctrl-c to quit)")
    try:
        await asyncio.Event().wait()
    finally:
        await periph.stop()


async def do_pair(args) -> None:
    p = Peripheral(lambda b: None, lambda u: None, args.adapter)
    await p.start()
    try:
        mac = args.bridge_mac or await p.address()
    finally:
        await p.stop()
    st = await pairmod.pair(args.key_file, mac)
    print(f"paired keypad {st['keypad_mac']} -> bridge {mac}. Now run: skbridge run")


def main() -> None:
    ap = argparse.ArgumentParser(prog="skbridge")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--adapter", default="hci0")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pp = sub.add_parser("pair", help="link a keypad (put it in pairing mode first)")
    pp.add_argument("--key-file", default="~/.config/opensb/keypad.json")
    pp.add_argument("--bridge-mac", help="override the address written into the keypad")
    rp = sub.add_parser("run", help="emulate the lock and print keypad events")
    rp.add_argument("--iv-grace", type=float, default=5.0, metavar="SECONDS",
                    help="discard the session IV this long after the keypad disconnects "
                         "(default 5; negative keeps it until the next IV request)")
    rp.add_argument("--allow-any-device", action="store_true",
                    help="accept connections from any address, not just the paired keypad")
    rp.add_argument("--require-bonding", action="store_true",
                    help="experimental: require an encrypted/bonded BLE link")
    rp.add_argument("--initiate-pairing", action="store_true",
                    help="experimental: after the keypad connects, ask it to pair "
                         "(sends an SMP Security Request); implies --require-bonding")
    args = ap.parse_args()
    if hasattr(args, "key_file"):
        import os
        args.key_file = os.path.expanduser(args.key_file)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(name)s: %(message)s")
    try:
        asyncio.run(run(args) if args.cmd == "run" else do_pair(args))
    except KeyboardInterrupt:
        pass
