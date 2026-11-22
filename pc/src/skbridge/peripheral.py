"""BlueZ GATT server + advertisement posing as a SwitchBot Lock (dbus-fast)."""

import logging
from collections.abc import Callable

from dbus_fast import BusType, Message, MessageType, Variant
from dbus_fast.aio import MessageBus
from dbus_fast.service import PropertyAccess, ServiceInterface, dbus_property, method

from .protocol import ADV_COMPANY_ID, ADV_NAME, ADV_PAYLOAD, GATT_RX, GATT_SERVICE, GATT_TX

log = logging.getLogger("skbridge.peripheral")

APP = "/com/skbridge"
SVC = f"{APP}/service0"
TX = f"{SVC}/char0"
RX = f"{SVC}/char1"
ADV = f"{APP}/adv0"


class _Service(ServiceInterface):
    def __init__(self):
        super().__init__("org.bluez.GattService1")

    @dbus_property(access=PropertyAccess.READ)
    def UUID(self) -> "s":
        return GATT_SERVICE

    @dbus_property(access=PropertyAccess.READ)
    def Primary(self) -> "b":
        return True


class _Char(ServiceInterface):
    def __init__(self, uuid, flags, on_write=None, on_notify_state=None):
        super().__init__("org.bluez.GattCharacteristic1")
        self.uuid, self.flags = uuid, flags
        self.on_write, self.on_notify_state = on_write, on_notify_state
        self.notifying = False
        self.value = b""

    @dbus_property(access=PropertyAccess.READ)
    def UUID(self) -> "s":
        return self.uuid

    @dbus_property(access=PropertyAccess.READ)
    def Service(self) -> "o":
        return SVC

    @dbus_property(access=PropertyAccess.READ)
    def Flags(self) -> "as":
        return self.flags

    @dbus_property(access=PropertyAccess.READ)
    def Notifying(self) -> "b":
        return self.notifying

    @dbus_property(access=PropertyAccess.READ)
    def Value(self) -> "ay":
        return self.value

    @method()
    def ReadValue(self, options: "a{sv}") -> "ay":
        return self.value

    @method()
    def WriteValue(self, value: "ay", options: "a{sv}"):
        if self.on_write:
            self.on_write(bytes(value))

    @method()
    def StartNotify(self):
        self.notifying = True
        self.emit_properties_changed({"Notifying": True})
        if self.on_notify_state:
            self.on_notify_state(True)

    @method()
    def StopNotify(self):
        self.notifying = False
        self.emit_properties_changed({"Notifying": False})
        if self.on_notify_state:
            self.on_notify_state(False)

    def push(self, data: bytes):
        self.value = data
        self.emit_properties_changed({"Value": data})


class _Adv(ServiceInterface):
    def __init__(self):
        super().__init__("org.bluez.LEAdvertisement1")

    @dbus_property(access=PropertyAccess.READ)
    def Type(self) -> "s":
        return "peripheral"

    @dbus_property(access=PropertyAccess.READ)
    def ServiceUUIDs(self) -> "as":
        return [GATT_SERVICE]

    @dbus_property(access=PropertyAccess.READ)
    def ManufacturerData(self) -> "a{qv}":
        return {ADV_COMPANY_ID: Variant("ay", ADV_PAYLOAD)}

    @dbus_property(access=PropertyAccess.READ)
    def LocalName(self) -> "s":
        return ADV_NAME

    @method()
    def Release(self):
        log.info("advertisement released by BlueZ")


class _ObjectManager(ServiceInterface):
    def __init__(self, tx: _Char, rx: _Char):
        super().__init__("org.freedesktop.DBus.ObjectManager")
        self.tx, self.rx = tx, rx

    @method()
    def GetManagedObjects(self) -> "a{oa{sa{sv}}}":
        def char(c):
            return {"org.bluez.GattCharacteristic1": {
                "UUID": Variant("s", c.uuid), "Service": Variant("o", SVC),
                "Flags": Variant("as", c.flags)}}
        return {
            SVC: {"org.bluez.GattService1": {
                "UUID": Variant("s", GATT_SERVICE), "Primary": Variant("b", True)}},
            TX: char(self.tx),
            RX: char(self.rx),
        }


class Peripheral:
    def __init__(self, on_write: Callable[[bytes], None],
                 on_connection: Callable[[bool], None], adapter: str = "hci0"):
        self.adapter = f"/org/bluez/{adapter}"
        self.on_connection = on_connection
        self.bus: MessageBus | None = None
        self.tx = _Char(GATT_TX, ["notify"])
        self.rx = _Char(GATT_RX, ["write", "write-without-response"], on_write=on_write)

    def notify(self, data: bytes) -> None:
        self.tx.push(data)

    async def start(self) -> None:
        bus = self.bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        bus.export(APP, _ObjectManager(self.tx, self.rx))
        bus.export(SVC, _Service())
        bus.export(TX, self.tx)
        bus.export(RX, self.rx)
        bus.export(ADV, _Adv())

        await bus.call(Message(
            destination="org.freedesktop.DBus", path="/org/freedesktop/DBus",
            interface="org.freedesktop.DBus", member="AddMatch", signature="s",
            body=["type='signal',sender='org.bluez',"
                  "interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',"
                  "arg0='org.bluez.Device1'"]))
        bus.add_message_handler(self._on_signal)

        await self._set_adapter("Powered", Variant("b", True))
        await self._call("org.bluez.GattManager1", "RegisterApplication", "oa{sv}", [APP, {}])
        await self._call("org.bluez.LEAdvertisingManager1", "RegisterAdvertisement",
                         "oa{sv}", [ADV, {}])
        log.info("advertising as %s on %s", ADV_NAME, self.adapter)

    def _on_signal(self, msg: Message) -> bool:
        if (msg.message_type == MessageType.SIGNAL and msg.member == "PropertiesChanged"
                and msg.body and msg.body[0] == "org.bluez.Device1"
                and "Connected" in msg.body[1]):
            self.on_connection(bool(msg.body[1]["Connected"].value))
        return False

    async def _call(self, iface, member, sig, body):
        reply = await self.bus.call(Message(
            destination="org.bluez", path=self.adapter, interface=iface,
            member=member, signature=sig, body=body))
        if reply.message_type == MessageType.ERROR:
            raise RuntimeError(f"{member}: {reply.body}")
        return reply

    async def _set_adapter(self, prop, value):
        await self._call("org.freedesktop.DBus.Properties", "Set", "ssv",
                         ["org.bluez.Adapter1", prop, value])

    async def address(self) -> str:
        r = await self._call("org.freedesktop.DBus.Properties", "Get", "ss",
                             ["org.bluez.Adapter1", "Address"])
        return r.body[0].value

    async def stop(self) -> None:
        if self.bus:
            try:
                await self._call("org.bluez.LEAdvertisingManager1",
                                 "UnregisterAdvertisement", "o", [ADV])
                await self._call("org.bluez.GattManager1", "UnregisterApplication", "o", [APP])
            except Exception:  # noqa: BLE001
                pass
            self.bus.disconnect()
