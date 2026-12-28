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
    """The camera refused a login or a request."""


class LoginRefused(Rejected):
    """Trying the same login again could lock the camera."""


class Unavailable(Problem):
    """There was no reliable answer from the camera."""


def _is_object(response: requests.Response) -> bool:
    try:
        return isinstance(response.json(), dict)
    except (ValueError, requests.RequestException):
        return False


class _LocalTransport(pyTapo):
    """Pin PyTapo's HTTP behaviour for the lifetime of this camera session."""

    def __init__(self, host: str, port: int, password: str):
        super().__init__(host, port, "admin", password, asyncHandler=None, retryStok=False)

    def _isSecureConnection(self):
        # PyTapo's legacy fallback would send a reusable password hash.
        if not super()._isSecureConnection():
            raise LoginRefused(
                "The camera did not offer the encrypted login this tool needs. Check the IP and "
                "Third-Party Compatibility. If wrong passwords locked it, wait before trying again."
            )
        return True

    def _refreshStok(self, loginRetryCount=0):
        try:
            return super()._refreshStok(loginRetryCount)
        except (Problem, OSError, ValueError):
            raise
        except Exception as exc:
            # A lost reply is an OSError and a damaged one a ValueError. In every other case the
            # camera answered without starting a session.
            raise LoginRefused(
                "Camera login refused. Check the password. "
                "If wrong passwords locked the camera, wait before trying again."
            ) from exc

    async def authenticate(self, retry=False):
        result = await super().authenticate(retry)
        # Without seq PyTapo skips encryption. Without stok it logs in before every request.
        if self.seq is None or not self.stok:
            raise LoginRefused("Camera login did not establish an encrypted session.")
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
        if self.isSecureConnectionCached and not self.stok:
            # Get the HTTP status of a login reply even if the rest of it cannot be read.
            kwargs["stream"] = True
        response = super()._request(method, url, **kwargs)
        if not self.stok and not _is_object(response):
            # Once the camera has offered an encrypted login, an HTTP error is a refusal.
            if self.isSecureConnectionCached and not response.ok:
                raise Exception("HTTP error during login")
            # PyTapo tries again after a ValueError, which suits a damaged reply.
            raise ValueError("Damaged login reply")
        return response


def _result(response: dict, method: str) -> dict:
    if not isinstance(response, dict) or type(response.get("error_code")) is not int:
        raise Unavailable("The camera returned an unrecognized response.")
    code = response["error_code"]
    if code == -40105:
        raise Rejected(
            f"The camera's firmware has no {method} command (-40105), so this tool cannot switch it."
        )
    if code == -40401:
        raise Rejected("The camera ended this session (-40401). Another app may be using it.")
    if code != 0:
        raise Rejected(f"Camera returned error {code} for {method}.")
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

    async def _call(self, body: dict, *, renew: bool = False) -> dict:
        try:
            # PyTapo retries by logging in again, and another camera could answer that login.
            retry = 0 if renew else MAX_LOGIN_RETRIES
            response = await self.transport.send(body, retry=retry)
        except Problem:
            raise
        except Exception as exc:
            # PyTapo exceptions can contain full requests and authentication data.
            raise Unavailable("No reliable reply from the camera. Check its IP address.") from exc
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
            raw = network.get("ssid")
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

    async def scan(self, expected: Status) -> Scan:
        """Only a scan can log in again. The check after it and any join stay in its session."""
        query = self._standalone("scanApList", {"onboarding": {"scan": {}}})
        scan = Scan.parse(await self._call(query, renew=True))
        if await self.status() != expected:
            raise Problem("Camera identity or network changed during the scan.")
        return scan

    async def join(self, payload: dict) -> None:
        await self._call(self._standalone("connectAp", payload))
