"""Direct endpoint I/O with a USB device via pyusb.

Where :mod:`wirehunt_mcp.capture.usbmon` watches the bus, this backend *is* the
host side of the conversation: it claims an interface and reads an IN endpoint,
which is what you want when the device is yours and nothing else is driving it.

Interface ids look like ``usb:1A86:7523`` (vendor:product), optionally with an
endpoint suffix: ``usb:1A86:7523/0x81``.
"""

from __future__ import annotations

from typing import Any

from wirehunt_mcp.capture.base import CaptureBackend, CaptureLink, CaptureUnavailable, RawFrame
from wirehunt_mcp.models import Direction, InterfaceInfo

_IMPORT_HINT = "pip install 'wirehunt-mcp[usb]'"


def _import_usb():  # pragma: no cover - trivial import shim
    try:
        import usb.core  # type: ignore[import-not-found]
        import usb.util  # type: ignore[import-not-found]
    except ImportError as exc:
        raise CaptureUnavailable(f"pyusb is not installed ({_IMPORT_HINT})") from exc
    return usb


def _parse_target(target: str) -> tuple[int, int, int | None]:
    """``1A86:7523/0x81`` -> ``(0x1A86, 0x7523, 0x81)``."""
    endpoint: int | None = None
    ids = target
    if "/" in target:
        ids, _, endpoint_text = target.partition("/")
        endpoint = int(endpoint_text, 16 if endpoint_text.lower().startswith("0x") else 10)
    if ":" not in ids:
        raise CaptureUnavailable("usb interface id must be usb:VID:PID, e.g. usb:1A86:7523")
    vendor_text, _, product_text = ids.partition(":")
    try:
        return int(vendor_text, 16), int(product_text, 16), endpoint
    except ValueError as exc:
        raise CaptureUnavailable(f"'{ids}' is not a VID:PID pair of hex numbers") from exc


class UsbDeviceLink(CaptureLink):
    supports_write = True

    def __init__(self, target: str, options: dict[str, Any]) -> None:
        usb = _import_usb()
        vendor, product, endpoint_address = _parse_target(target)
        self.label = f"usb:{vendor:04X}:{product:04X}"

        device = usb.core.find(idVendor=vendor, idProduct=product)
        if device is None:
            raise CaptureUnavailable(f"no USB device with VID:PID {vendor:04X}:{product:04X}")

        self._usb = usb
        self._device = device
        self._detached: list[int] = []

        try:
            configuration = device.get_active_configuration()
        except usb.core.USBError:
            device.set_configuration()
            configuration = device.get_active_configuration()

        interface_number = int(options.get("interface", configuration[(0, 0)].bInterfaceNumber))
        interface = configuration[(interface_number, int(options.get("alternate", 0)))]

        # On Linux a kernel driver (cdc_acm, usbhid, ...) usually owns the
        # interface already; take it back and remember to hand it over on close.
        try:
            if device.is_kernel_driver_active(interface_number):
                device.detach_kernel_driver(interface_number)
                self._detached.append(interface_number)
        except (NotImplementedError, usb.core.USBError):
            pass

        self._interface_number = interface_number
        self._in = self._pick_endpoint(interface, usb.util.ENDPOINT_IN, endpoint_address)
        self._out = self._pick_endpoint(interface, usb.util.ENDPOINT_OUT, None)
        if self._in is None:
            raise CaptureUnavailable(f"{self.label} interface {interface_number} has no IN endpoint")
        self.supports_write = self._out is not None
        self._read_size = int(options.get("read_size", self._in.wMaxPacketSize))

    def _pick_endpoint(self, interface, wanted_direction: int, address: int | None):
        usb = self._usb
        for endpoint in interface:
            if address is not None and endpoint.bEndpointAddress != address:
                continue
            if usb.util.endpoint_direction(endpoint.bEndpointAddress) == wanted_direction:
                return endpoint
        return None

    def poll(self, timeout: float) -> list[RawFrame]:
        usb = self._usb
        try:
            data = self._in.read(self._read_size, timeout=max(1, int(timeout * 1000)))
        except usb.core.USBTimeoutError:
            return []
        except usb.core.USBError as exc:
            # errno 110 is a timeout on backends that don't raise the subclass.
            if getattr(exc, "errno", None) in (110, None):
                return []
            raise
        payload = bytes(data)
        if not payload:
            return []
        return [
            RawFrame(
                payload,
                Direction.IN,
                meta={"endpoint": f"0x{self._in.bEndpointAddress:02X}"},
            )
        ]

    def write(self, payload: bytes) -> dict[str, Any]:
        if self._out is None:
            raise CaptureUnavailable(f"{self.label} has no OUT endpoint on this interface")
        written = self._out.write(payload, timeout=2000)
        return {
            "written": int(written),
            "endpoint": f"0x{self._out.bEndpointAddress:02X}",
            "device": self.label,
        }

    def close(self) -> None:
        usb = self._usb
        try:
            usb.util.dispose_resources(self._device)
            for interface_number in self._detached:
                try:
                    self._device.attach_kernel_driver(interface_number)
                except Exception:
                    pass
            self._detached.clear()
        except Exception:
            pass


class UsbDeviceBackend(CaptureBackend):
    scheme = "usb"

    @classmethod
    def availability(cls) -> tuple[bool, str]:
        try:
            _import_usb()
        except CaptureUnavailable as exc:
            return False, str(exc)
        return True, "ready"

    @classmethod
    def list_interfaces(cls) -> list[InterfaceInfo]:
        try:
            usb = _import_usb()
        except CaptureUnavailable as exc:
            return [InterfaceInfo(id="usb:<VID>:<PID>", kind="usb", description=str(exc), available=False)]

        interfaces: list[InterfaceInfo] = []
        try:
            devices = list(usb.core.find(find_all=True) or [])
        except usb.core.NoBackendError:
            return [
                InterfaceInfo(
                    id="usb:<VID>:<PID>",
                    kind="usb",
                    description="pyusb found no backend - install libusb-1.0",
                    available=False,
                )
            ]

        for device in devices:
            try:
                product = device.product or ""
                manufacturer = device.manufacturer or ""
            except Exception:
                # Reading strings needs permission on the device node.
                product = manufacturer = ""
            description = " ".join(part for part in (manufacturer, product) if part)
            interfaces.append(
                InterfaceInfo(
                    id=f"usb:{device.idVendor:04X}:{device.idProduct:04X}",
                    kind="usb",
                    description=description or f"USB device {device.idVendor:04X}:{device.idProduct:04X}",
                    detail={"bus": device.bus, "address": device.address},
                )
            )
        return interfaces

    @classmethod
    def open(cls, target: str, options: dict[str, Any]) -> CaptureLink:
        return UsbDeviceLink(target, options)
