"""Access point selection and request construction. No I/O with cameras here."""

import base64
import binascii
import os
import re
import subprocess
from dataclasses import dataclass, field

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class Problem(Exception):
    """A message safe to display to the user."""


def mac(value: str) -> str:
    """Compare MACs consistently across camera and NetworkManager formats."""
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9a-fA-F]{2}([:-]?)[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){4}", value
    ):
        raise Problem("Expected a six-byte MAC address such as 02:00:00:00:00:01.")
    raw = bytes.fromhex(value.replace("-", "").replace(":", ""))
    if raw[0] & 1 or not any(raw):
        raise Problem("Expected a unicast MAC address.")
    return raw.hex(":").upper()


def validate_ssid(value: str) -> None:
    if not isinstance(value, str) or not 1 <= len(value.encode()) <= 32 or not value.isprintable():
        raise Problem("Expected a printable SSID of 1 to 32 UTF-8 bytes.")


@dataclass(frozen=True)
class AccessPoint:
    ssid: str
    bssid: str
    auth: int
    encryption: int
    rssi: int = field(compare=False)
    local: bool = False
    camera_bssid: str | None = None

    @property
    def supported(self) -> bool:
        # The codes for ordinary password-protected networks in python-kasa's recorded scans.
        return self.auth in (3, 4) and self.encryption in (2, 3)

    def describe(self) -> str:
        security = "WPA2-PSK" if self.supported else "unsupported security"
        source = "local adapter" if self.local else f"camera signal {self.rssi}"
        return f"{self.ssid!r}  {self.bssid}  {security}  {source}"


@dataclass(frozen=True)
class Scan:
    networks: tuple[AccessPoint, ...]
    public_key: str

    @classmethod
    def parse(cls, result: dict) -> "Scan":
        try:
            block = result["onboarding"]
            scan = block.get("scan", block)
            rows = scan["ap_list"]
            if not isinstance(rows, list):
                raise ValueError
            networks = tuple(
                AccessPoint(
                    ap["ssid"],
                    mac(ap["bssid"]),
                    int(ap["auth"]),
                    int(ap["encryption"]),
                    int(ap["rssi"]),
                    camera_bssid=ap["bssid"],
                )
                for ap in rows
            )
            if any(not isinstance(ap.ssid, str) for ap in networks):
                raise ValueError
            return cls(networks, scan.get("public_key") or scan.get("publicKey") or "")
        except (TypeError, AttributeError, ValueError, KeyError) as exc:
            raise Problem("The camera returned an invalid Wi-Fi scan.") from exc


def local_networks(interface: str) -> tuple[AccessPoint, ...]:
    """Read visible WPA2 Personal radios from NetworkManager. Never activate a profile."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", interface):
        raise Problem("Invalid Wi-Fi interface name.")
    command = [
        "nmcli",
        "--terse",
        "--escape",
        "no",
        "--fields",
        "FREQ,SECURITY,BSSID,SSID",
        "device",
        "wifi",
        "list",
        "ifname",
        interface,
        "--rescan",
        "yes",
    ]
    try:
        out = subprocess.run(
            command,
            check=True,
            timeout=25,
            capture_output=True,
            encoding="utf-8",
            env={**os.environ, "LC_ALL": "C.UTF-8"},
        ).stdout
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise Problem(
            "Could not scan with nmcli. Check NetworkManager and the Wi-Fi interface."
        ) from exc

    networks = []
    for line in out.splitlines():
        # The SSID is last so colons in a name survive nmcli's terse output.
        row = re.fullmatch(r"(\d+)(?: MHz)?:WPA2:([0-9A-Fa-f:]{17}):(.+)", line)
        if row and 2412 <= int(row[1]) <= 2484:
            # The camera's RSSI field is a category, not nmcli's percentage.
            # 2 is the nominal value used in the empty-scan C500 experiment.
            networks.append(AccessPoint(row[3], mac(row[2]), 4, 3, 2, local=True))
    return tuple(networks)


def choose(scan: Scan, ssid: str, bssid: str | None, interface: str | None) -> AccessPoint:
    networks = scan.networks
    if not networks:
        if not interface or not bssid:
            raise Problem("Empty camera scan. A local fallback needs both --interface and --bssid.")
        networks = local_networks(interface)
    candidates = [ap for ap in networks if ap.ssid == ssid and (not bssid or ap.bssid == bssid)]
    if not candidates:
        raise Problem("The requested SSID and access point were not found. Run scan again.")
    if len(candidates) > 1:
        raise Problem("Ambiguous access point. Run scan and supply one exact --bssid.")
    ap = candidates[0]
    if not ap.supported:
        raise Problem("Only WPA2-Personal networks are supported.")
    return ap


def encrypt_password(public_key: str, password: bytes) -> str:
    if not re.fullmatch(rb"[ -~]{8,63}", password):
        raise Problem("Expected a WPA2 passphrase of 8 to 63 printable ASCII characters.")
    try:
        encoded = public_key.strip().encode("ascii")
        if encoded.startswith(b"-----BEGIN"):
            key = serialization.load_pem_public_key(encoded)
        else:
            key = serialization.load_der_public_key(base64.b64decode(encoded, validate=True))
        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError
        return base64.b64encode(key.encrypt(password, padding.PKCS1v15())).decode("ascii")
    except (AttributeError, ValueError, TypeError, binascii.Error, UnsupportedAlgorithm) as exc:
        raise Problem(
            "The camera did not provide a usable Wi-Fi setup key, so this tool cannot switch it. "
            "Update its firmware and scan again, or try 'kasa wifi join' from python-kasa."
        ) from exc


def join_payload(ap: AccessPoint, public_key: str, password: bytes) -> dict:
    """Build a single authenticated camera's onboarding.connect payload."""
    return {
        "onboarding": {
            "connect": {
                "ssid": ap.ssid,
                "bssid": ap.camera_bssid or ap.bssid.replace(":", "-"),
                "auth": ap.auth,
                "encryption": ap.encryption,
                "rssi": ap.rssi,
                "unique_key": 1,
                "password": encrypt_password(public_key, password),
            }
        }
    }
