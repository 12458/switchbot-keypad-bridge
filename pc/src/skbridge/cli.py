"""skbridge: `pair` links the keypad, `run` emulates the lock and prints events."""

import argparse
import asyncio
import logging
import time

from . import pair as pairmod
from .peripheral import Peripheral
from .protocol import CommandType, SWITCHBOT_OUI
from .session import Action, LockSession
from .state import KeypadState, respond


def ts() -> str:
    return time.strftime("%H:%M:%S")


async def run(args) -> None:
    st = pairmod.load_state()
    session = LockSession(bytes.fromhex(st["shared_key"]))
    state = KeypadState()
    periph: Peripheral

    def on_write(frame: bytes) -> None:
        action = session.process_frame(frame)
        if action is Action.SEND_IV:
            periph.notify(session.iv_response)
            return
        if action is not Action.COMMAND:
            return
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

    def on_connection(up: bool) -> None:
        print(f"[{ts()}] device {'connected' if up else 'disconnected'}")
        if up:
            session.reset_transport()

    def on_paired(up: bool) -> None:
        print(f"[{ts()}] device {'paired (bonded)' if up else 'unpaired'}")

    periph = Peripheral(on_write, on_connection, args.adapter,
                        require_bonding=args.require_bonding, on_paired=on_paired,
                        initiate_pairing=args.initiate_pairing)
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
