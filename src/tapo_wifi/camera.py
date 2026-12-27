"""Authenticated camera protocol, isolated from the command line."""

import base64
import secrets
import time
from dataclasses import dataclass

import requests
from pytapo.const import MAX_LOGIN_RETRIES
from pytapo.transport.pytapo.const import TRANSIENT_REQUEST_RETRIES
from pytapo.transport.pytapo.pytapo import pyTapo
from pytapo.transport.pytapo.TlsAdapter import TlsAdapter

from .wifi import Problem, Scan, mac


class Rejected(Problem):
    """The camera returned an explicit error code."""


class Unavailable(Problem):
    """There was no reliable answer from the camera."""


class _LocalTransport(pyTapo):
    """Pin PyTapo's HTTP behaviour for the lifetime of this camera session."""

    def __init__(self, host: str, port: int, password: str):
        super().__init__(host, port, "admin", password, asyncHandler=None, retryStok=False)

    def _isSecureConnection(self):
        # PyTapo's legacy fallback would send a reusable password hash.
        if not super()._isSecureConnection():
            raise Problem("Unsupported camera login. Check the IP and encrypted login support.")
        return True

    async def authenticate(self, retry=False):
        result = await super().authenticate(retry)
        # PyTapo skips command encryption if login returned only a session token.
        if self.seq is None or self.isSecureConnectionCached is not True:
            raise Problem("Camera login did not establish an encrypted session.")
        return result

    def _request(self, method, url, **kwargs):
        if not self.session:
            self.session = requests.Session()
            self.session.trust_env = False
            self.session.mount("https://", TlsAdapter(max_retries=0))
        # PyTapo has an HTTP retry layer independent of its command retry count.
        kwargs.update(
            transientRetryCount=TRANSIENT_REQUEST_RETRIES, allow_redirects=False, timeout=(5, 20)
        )
        return super()._request(method, url, **kwargs)


def _result(response: dict, method: str) -> dict:
    if not isinstance(response, dict) or type(response.get("error_code")) is not int:
        raise Unavailable("The camera returned an unrecognized response.")
    if response["error_code"] == -40105 and method in ("scanApList", "connectAp"):
        message = f"Scan-based switching is unsupported ({method} unavailable, -40105)."
        if method == "scanApList":
            message += " --interface cannot supply the setup key. No change sent."
        raise Rejected(message)
    if response["error_code"] != 0:
        raise Rejected(f"Camera returned error {response['error_code']} for {method}.")
    return response.get("result") or {}


@dataclass(frozen=True)
class Status:
    model: str
    hardware: str
    firmware: str
    mac: str
    ssid: str

    def matches_ssid(self, name: str) -> bool:
        return self.ssid == name or self.ssid == base64.b64encode(name.encode()).decode("ascii")

    def describe_ssid(self) -> str:
        # Some firmware reports the name as Base64, and nothing in the reply says so.
        try:
            name = base64.b64decode(self.ssid, validate=True).decode()
        except ValueError:
            name = ""
        hint = f" (decodes to {name!r})" if name and name.isprintable() else ""
        return f"{self.ssid!r}{hint}"

    def describe(self) -> str:
        return (
            f"{self.model!r}  HW {self.hardware!r}  FW {self.firmware!r}\n"
            f"Camera MAC {self.mac}  Wi-Fi {self.describe_ssid()}"
        )


class Camera:
    def __init__(self, host: str, port: int, password: str):
        self.transport = _LocalTransport(host, port, password)
        self.terminal = base64.b64encode(secrets.token_bytes(16)).decode("ascii")

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.transport.close()

    async def _call(self, body: dict, *, write: bool = False) -> dict:
        try:
            # Reads can renew an expired session. Never replay a join.
            retry = MAX_LOGIN_RETRIES if write else 0
            response = await self.transport.send(body, retry=retry)
        except Problem:
            raise
        except Exception as exc:
            # PyTapo exceptions can contain full requests and authentication data.
            if str(exc).startswith(("Invalid authentication data", "Temporary Suspension")):
                raise Rejected("Camera login refused. Check credentials before retrying.") from exc
            raise Unavailable(
                "Cannot read a reply. Check the address and Tapo credentials."
            ) from exc
        return _result(response, body["method"])

    async def _read(self, method: str, params: dict) -> dict:
        query = {"method": method, "params": params}
        result = await self._call({"method": "multipleRequest", "params": {"requests": [query]}})
        try:
            (response,) = result["responses"]
        except (ValueError, TypeError, KeyError) as exc:
            raise Problem("Unexpected camera status response.") from exc
        # Some firmware omits the inner success code on read-only requests.
        # Keep explicit acknowledgement mandatory for the outer request and joins.
        if isinstance(response, dict) and "error_code" not in response and "result" in response:
            return response["result"]
        return _result(response, method)

    async def status(self) -> Status:
        device = await self._read("getDeviceInfo", {"device_info": {"name": ["basic_info"]}})
        network = await self._read("getConnectionType", {"network": {"get_connection_type": {}}})
        try:
            info = device.get("device_info", {}).get("basic_info", device)
            raw = network["ssid"]
            if (
                not isinstance(raw, str)
                or not raw
                or network.get("link_type", "wifi") not in ("wifi", "wireless")
            ):
                raise Problem("The camera did not report a current Wi-Fi connection.")
            return Status(
                info["device_model"],
                info.get("hw_version", "?"),
                info.get("sw_version", "?"),
                mac(info["mac"]),
                raw,
            )
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise Problem("Camera identity or Wi-Fi status was incomplete.") from exc

    def _standalone(self, method: str, params: dict) -> dict:
        # python-kasa found that scanApList and connectAp fail inside multipleRequest.
        return {
            "method": method,
            "params": params,
            "terminal_uuid": self.terminal,
            "request_time_milis": round(time.time() * 1000),
        }

    async def scan(self) -> Scan:
        query = self._standalone("scanApList", {"onboarding": {"scan": {}}})
        return Scan.parse(await self._call(query))

    async def join(self, payload: dict) -> None:
        await self._call(self._standalone("connectAp", payload), write=True)

    async def join_c310(self, ssid: str, password: bytes) -> None:
        # This action uses the encrypted session without a separate onboarding key.
        fields = {"ssid": ssid, "pwd": password.decode("ascii")}
        await self._call(
            {"method": "do", "wlan": {"change_sta_connect_config": fields}}, write=True
        )
