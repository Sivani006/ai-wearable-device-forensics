"""Modular Live Wearable Device Adapter Architecture.

Strict Honesty Policy:
- Never simulates a successful real-device connection.
- Never fabricates or replays fake live device telemetry as real data.
- Clearly reports hardware, OS, browser, or API authorization limitations and
  directs users to Offline Forensic File Analysis when unavailable.
"""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import shutil
import subprocess
from typing import Any, Dict, List, Optional

import httpx


class AdapterCapability:
    def __init__(
        self,
        *,
        adapter_id: str,
        name: str,
        transport: str,
        description: str,
        requires_browser_permission: bool = False,
        requires_api_token: bool = False,
        supported: bool,
        limitation_notice: Optional[str] = None,
        offline_alternative_hint: str = "Export device logs (.csv, .json, .log, .txt) and upload via Offline File Analysis.",
    ):
        self.adapter_id = adapter_id
        self.name = name
        self.transport = transport
        self.description = description
        self.requires_browser_permission = requires_browser_permission
        self.requires_api_token = requires_api_token
        self.supported = supported
        self.limitation_notice = limitation_notice
        self.offline_alternative_hint = offline_alternative_hint

    def to_dict(self) -> Dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "name": self.name,
            "transport": self.transport,
            "description": self.description,
            "requires_browser_permission": self.requires_browser_permission,
            "requires_api_token": self.requires_api_token,
            "supported": self.supported,
            "limitation_notice": self.limitation_notice,
            "offline_alternative_hint": self.offline_alternative_hint,
        }


class BaseDeviceAdapter(ABC):
    adapter_id: str
    name: str
    transport: str

    @abstractmethod
    def probe_capability(self) -> AdapterCapability:
        """Check whether this integration is genuinely available in the current environment."""

    @abstractmethod
    def authorize_and_connect(
        self,
        *,
        authorization_granted: bool,
        device_name: Optional[str] = None,
        device_identifier: Optional[str] = None,
        credentials: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Validate real user authorization & connect to actual hardware/API."""

    def collect_events(self, session_metadata: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Pull real events if adapter supports server-side polling (default: push-based)."""
        return []


class WebBLEAdapter(BaseDeviceAdapter):
    adapter_id = "web_ble"
    name = "Web Bluetooth Low Energy (BLE GATT)"
    transport = "WEB_BLE"

    def probe_capability(self) -> AdapterCapability:
        return AdapterCapability(
            adapter_id=self.adapter_id,
            name=self.name,
            transport=self.transport,
            description=(
                "Connects to real BLE wearables (Heart Rate, Battery, Device Info GATT profiles) "
                "using the browser's official navigator.bluetooth API with explicit user pairing."
            ),
            requires_browser_permission=True,
            supported=True,
            limitation_notice=(
                "Requires Chromium-based browser (Chrome/Edge) over localhost or HTTPS, Bluetooth hardware "
                "enabled on host, and user-approved BLE device pairing. Browser permission is checked client-side."
            ),
            offline_alternative_hint=(
                "If your wearable is not BLE-discoverable or browser Web Bluetooth is unsupported, "
                "export Bluetooth HCI/activity logs and use Offline File Analysis."
            ),
        )

    def authorize_and_connect(
        self,
        *,
        authorization_granted: bool,
        device_name: Optional[str] = None,
        device_identifier: Optional[str] = None,
        credentials: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not authorization_granted or not device_identifier:
            return {
                "connected": False,
                "reason": (
                    "Web Bluetooth pairing was not completed or user authorization was not granted. "
                    "Select a real BLE wearable in the browser pairing prompt."
                ),
                "use_offline_alternative": True,
            }
        return {
            "connected": True,
            "device_name": device_name or "Authorized BLE Wearable",
            "device_identifier": device_identifier,
            "data_collection_status": "STREAMING_GATT",
            "metadata": {
                "gatt_services": (credentials or {}).get("gatt_services", []),
                "authorized_at": datetime.now(timezone.utc).isoformat(),
            },
        }


class UsbAdbWearAdapter(BaseDeviceAdapter):
    adapter_id = "usb_adb"
    name = "Wear OS / Android USB Bridge (ADB)"
    transport = "USB_ADB"

    def _find_authorized_adb_devices(self) -> tuple[bool, List[Dict[str, str]], str]:
        adb_path = shutil.which("adb")
        if not adb_path:
            return False, [], "Android Debug Bridge (adb) executable was not found in system PATH."
        try:
            proc = subprocess.run(
                [adb_path, "devices", "-l"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            lines = [ln.strip() for ln in proc.stdout.splitlines()[1:] if ln.strip()]
            devices = []
            for ln in lines:
                parts = ln.split()
                if len(parts) >= 2 and parts[1] == "device":
                    devices.append({"serial": parts[0], "details": " ".join(parts[2:])})
            if not devices:
                return True, [], "ADB is available, but zero authorized Wear OS / Android USB devices are connected."
            return True, devices, "Authorized USB device(s) detected."
        except Exception as exc:
            return False, [], f"Unable to query ADB USB bridge: {exc}"

    def probe_capability(self) -> AdapterCapability:
        adb_ok, devices, message = self._find_authorized_adb_devices()
        return AdapterCapability(
            adapter_id=self.adapter_id,
            name=self.name,
            transport=self.transport,
            description="Reads authorized Wear OS / Android companion device metadata and logs over USB ADB.",
            supported=adb_ok and len(devices) > 0,
            limitation_notice=message if not (adb_ok and devices) else f"Detected {len(devices)} authorized device(s).",
            offline_alternative_hint="Export Wear OS bugreport/logcat files and upload them in Offline File Analysis.",
        )

    def authorize_and_connect(
        self,
        *,
        authorization_granted: bool,
        device_name: Optional[str] = None,
        device_identifier: Optional[str] = None,
        credentials: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not authorization_granted:
            return {
                "connected": False,
                "reason": "Explicit user authorization is required before querying USB ADB wearable interfaces.",
                "use_offline_alternative": True,
            }
        adb_ok, devices, message = self._find_authorized_adb_devices()
        if not adb_ok or not devices:
            return {
                "connected": False,
                "reason": message,
                "use_offline_alternative": True,
            }
        target = devices[0]
        if device_identifier:
            matched = [d for d in devices if d["serial"] == device_identifier]
            if not matched:
                return {
                    "connected": False,
                    "reason": f"Requested USB device '{device_identifier}' is not connected or unauthorized.",
                    "use_offline_alternative": True,
                }
            target = matched[0]
        return {
            "connected": True,
            "device_name": device_name or f"WearOS-USB ({target['serial']})",
            "device_identifier": target["serial"],
            "data_collection_status": "POLLING_ADB",
            "metadata": {"adb_details": target["details"], "serial": target["serial"]},
        }

    def collect_events(self, session_metadata: Dict[str, Any]) -> List[Dict[str, Any]]:
        adb_path = shutil.which("adb")
        serial = session_metadata.get("serial")
        if not adb_path or not serial:
            return []
        try:
            proc = subprocess.run(
                [adb_path, "-s", serial, "shell", "dumpsys", "battery"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            return [
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "device_id": serial,
                    "device_type": "WearOS-USB",
                    "event_type": "SYSTEM_ACTIVITY",
                    "connection_status": "SUCCESS",
                    "data_volume_bytes": float(len(proc.stdout.encode("utf-8"))),
                    "raw_payload": {"source": "adb_dumpsys_battery", "excerpt": proc.stdout[:400]},
                }
            ]
        except Exception:
            return []


class FitbitOfficialApiAdapter(BaseDeviceAdapter):
    adapter_id = "fitbit_api"
    name = "Fitbit Official Web API (OAuth2)"
    transport = "COMPANION_API"

    def probe_capability(self) -> AdapterCapability:
        return AdapterCapability(
            adapter_id=self.adapter_id,
            name=self.name,
            transport=self.transport,
            description=(
                "Connects to official Fitbit Web API endpoints (api.fitbit.com) using a user-supplied "
                "OAuth2 Bearer access token to pull real wearable device metadata and sync logs."
            ),
            requires_api_token=True,
            supported=True,
            limitation_notice=(
                "Requires a valid user-authorized Fitbit OAuth2 Bearer token with 'settings' and 'activity' scopes. "
                "Without a valid token, live sync is blocked."
            ),
            offline_alternative_hint=(
                "Download your official Fitbit archive (JSON/CSV) via Google Takeout and analyze it in Offline File Analysis."
            ),
        )

    def authorize_and_connect(
        self,
        *,
        authorization_granted: bool,
        device_name: Optional[str] = None,
        device_identifier: Optional[str] = None,
        credentials: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        token = (credentials or {}).get("access_token", "").strip()
        if not authorization_granted or not token:
            return {
                "connected": False,
                "reason": (
                    "Fitbit OAuth2 Bearer access token and explicit user consent are required. "
                    "No credentials were supplied."
                ),
                "use_offline_alternative": True,
            }
        try:
            resp = httpx.get(
                "https://api.fitbit.com/1/user/-/devices.json",
                headers={"Authorization": f"Bearer {token}"},
                timeout=6.0,
            )
            if resp.status_code != 200:
                return {
                    "connected": False,
                    "reason": f"Fitbit API rejected authorization (HTTP {resp.status_code}). Check token scope/expiry.",
                    "use_offline_alternative": True,
                }
            devices = resp.json()
            primary = devices[0] if isinstance(devices, list) and devices else {}
            return {
                "connected": True,
                "device_name": device_name or primary.get("deviceVersion", "Fitbit Wearable"),
                "device_identifier": device_identifier or str(primary.get("id", "fitbit-account")),
                "data_collection_status": "CONNECTED_API",
                "metadata": {"fitbit_devices": devices},
            }
        except Exception as exc:
            return {
                "connected": False,
                "reason": f"Unable to reach official Fitbit API: {exc}",
                "use_offline_alternative": True,
            }


class CompanionStreamAdapter(BaseDeviceAdapter):
    adapter_id = "companion_stream"
    name = "Authorized Companion App Stream (REST/WS)"
    transport = "COMPANION_API"

    def probe_capability(self) -> AdapterCapability:
        return AdapterCapability(
            adapter_id=self.adapter_id,
            name=self.name,
            transport=self.transport,
            description=(
                "Opens an authenticated ingestion channel (/api/live/ingest) for an authorized mobile "
                "companion app or wearable gateway to push real telemetry events into the ML engine."
            ),
            requires_browser_permission=False,
            supported=True,
            limitation_notice=(
                "Opens a real listener session waiting for an authorized external companion app to POST events. "
                "No telemetry is generated unless your companion client transmits real records."
            ),
            offline_alternative_hint="If you have already exported companion logs, use Offline File Analysis.",
        )

    def authorize_and_connect(
        self,
        *,
        authorization_granted: bool,
        device_name: Optional[str] = None,
        device_identifier: Optional[str] = None,
        credentials: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not authorization_granted:
            return {
                "connected": False,
                "reason": "User authorization must be confirmed before opening a companion ingestion channel.",
                "use_offline_alternative": True,
            }
        return {
            "connected": True,
            "device_name": device_name or "Authorized Companion Gateway",
            "device_identifier": device_identifier or "COMPANION-GW-01",
            "data_collection_status": "AWAITING_REAL_STREAM",
            "metadata": {"ingest_endpoint": "/api/live/ingest"},
        }


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: Dict[str, BaseDeviceAdapter] = {
            "web_ble": WebBLEAdapter(),
            "usb_adb": UsbAdbWearAdapter(),
            "fitbit_api": FitbitOfficialApiAdapter(),
            "companion_stream": CompanionStreamAdapter(),
        }

    def list_capabilities(self) -> List[Dict[str, Any]]:
        return [adapter.probe_capability().to_dict() for adapter in self._adapters.values()]

    def get(self, adapter_id: str) -> Optional[BaseDeviceAdapter]:
        return self._adapters.get(adapter_id)


adapter_registry = AdapterRegistry()
