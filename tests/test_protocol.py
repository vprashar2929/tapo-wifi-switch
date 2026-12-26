import asyncio
import json
from types import SimpleNamespace

import pytest
import requests
from pytapo.const import EncryptionMethod

from tapo_wifi.camera import Camera, Rejected, Unavailable, _LocalTransport
from tapo_wifi.wifi import AccessPoint, Problem, Scan, choose, join_payload, local_networks, mac

BSSID = "02:00:00:00:11:22"
RADIO = AccessPoint("Garden", BSSID, 4, 3, 2)


@pytest.mark.parametrize(
    "replies, message",
    [
        ([{}], "Unsupported camera login"),
        ([{"error_code": -40211}], "Unsupported camera login"),
        (
            [
                {"error_code": -40413, "result": {"data": {"encrypt_type": ["3"]}}},
                {"error_code": 0, "result": {"stok": "mock-session"}},
            ],
            "encrypted session",
        ),
    ],
)
def test_incomplete_login_sends_only_probes(monkeypatch, replies, message):
    sent = []

    def http(self, method, url, **kwargs):
        sent.append(json.loads(kwargs["data"]))
        reply = replies[len(sent) - 1]
        return SimpleNamespace(status_code=200, json=lambda: reply)

    monkeypatch.setattr(requests.Session, "request", http)

    async def run():
        async with Camera("192.0.2.1", 443, "fixture") as cam:
            with pytest.raises(Problem, match=message):
                await cam.status()

    asyncio.run(run())
    assert len(sent) == len(replies)
    for probe in sent:
        assert probe["method"] == "login"
        assert set(probe["params"]) == {"username", "cnonce", "encrypt_type"}


@pytest.fixture
def secure_session(monkeypatch):
    def login(self):
        self.stok = "mock-session"
        self.isSecureConnectionCached = True
        self.passwordEncryptionMethod = EncryptionMethod.SHA256
        self.cnonce = "fixture"
        self.seq = 1
        self.lsk = self.ivb = bytes(16)

    monkeypatch.setattr(_LocalTransport, "_refreshStok", login)


def test_expired_session_retries_read(monkeypatch, secure_session):
    replies = iter(
        [{"error_code": -40401}, {"error_code": 0, "result": {"onboarding": {"ap_list": []}}}]
    )

    def http(self, method, url, **kwargs):
        return SimpleNamespace(status_code=200, json=lambda: next(replies))

    monkeypatch.setattr(requests.Session, "request", http)

    async def run():
        async with Camera("192.0.2.1", 443, "fixture") as cam:
            assert (await cam.scan()).networks == ()

    asyncio.run(run())


@pytest.mark.parametrize("outcome", ["reset", "invalid-json", "retry-code", "ok"])
def test_real_pytapo_http_layer_cannot_replay_join(outcome, monkeypatch, secure_session):
    """Use PyTapo's real retry paths and a synthetic session, with HTTP mocked."""
    requests_seen = []

    def http(self, method, url, **kwargs):
        requests_seen.append(json.loads(kwargs["data"]))
        assert self.trust_env is False
        assert kwargs["allow_redirects"] is False
        assert self.get_adapter(url).max_retries.total == 0
        if outcome == "reset":
            raise requests.ConnectionError(ConnectionResetError(104, "Connection reset by peer"))
        res = requests.Response()
        res.status_code = 200
        res._content = {
            "invalid-json": b"{",
            "retry-code": b'{"error_code":-40401}',
            "ok": b'{"error_code":0}',
        }[outcome]
        return res

    monkeypatch.setattr(requests.Session, "request", http)

    async def run():
        async with Camera("192.0.2.1", 443, "fixture") as cam:
            params = {"onboarding": {"connect": {"ssid": "Garden"}}}
            if outcome == "ok":
                await cam.join(params)
            else:
                with pytest.raises(Rejected if outcome == "retry-code" else Unavailable):
                    await cam.join(params)
            with pytest.raises(Problem, match="second join"):
                await cam.join(params)

    asyncio.run(run())
    (only,) = requests_seen
    assert only["method"] == "securePassthrough"


@pytest.mark.parametrize(
    "row",
    [
        {"ap_list": []},
        {"scan": {"ap_list": []}},
        {"ap_list": [], "publicKey": "invalid"},
    ],
)
def test_empty_scan_stops_without_opt_in(row):
    scan = Scan.parse({"onboarding": row})
    with pytest.raises(Problem, match="Empty"):
        choose(scan, "Garden", BSSID, None)
    with pytest.raises(Problem, match="Empty"):
        choose(scan, "Garden", None, "wlan0")


@pytest.mark.parametrize("block", [{}, {"scan": None}, {"ap_list": None}, {"ap_list": [{}]}])
def test_malformed_scan_is_not_empty(block):
    with pytest.raises(Problem):
        Scan.parse({"onboarding": block})


def test_do_not_override_camera_results_with_host_scan():
    with pytest.raises(Problem, match="not found"):
        choose(Scan((RADIO,), ""), "Another", BSSID, "wlan0")


def test_reject_unsupported_security():
    ap = AccessPoint("Garden", BSSID, 0, 0, 1)
    with pytest.raises(Problem, match="WPA2"):
        choose(Scan((ap,), ""), "Garden", BSSID, None)


def test_local_scan_filters_other_bands_and_security(monkeypatch):
    def nmcli(*args, **kwargs):
        return SimpleNamespace(
            stdout="\n".join(
                [
                    f"5300 MHz:WPA2:{BSSID}:Wrong band",
                    f"2412 MHz:WPA2 WPA3:{BSSID}:Mixed mode",
                    f"2437 MHz:WPA2 802.1X:{BSSID}:Enterprise",
                    f"2452 MHz:--:{BSSID}:Open",
                    f"2452 MHz:WPA2:{BSSID}:Guest: Wi-Fi",
                ]
            )
        )

    monkeypatch.setattr("subprocess.run", nmcli)
    (ap,) = local_networks("wlp0s1")
    assert ap.ssid == "Guest: Wi-Fi" and ap.local
    with pytest.raises(Problem):
        local_networks("--help")


def test_keep_original_camera_bssid_and_shape(public_key):
    row = dict(ssid="Garden", bssid=BSSID, auth=4, encryption=3, rssi=3)
    scan = Scan.parse({"onboarding": {"ap_list": [row], "public_key": public_key}})
    ap = choose(scan, "Garden", BSSID.replace(":", "-"), None)
    body = join_payload(ap, scan.public_key, b"test-secret")
    result = body["onboarding"]["connect"]
    assert all(result[k] == v for k, v in row.items())
    assert result["unique_key"] == 1


@pytest.mark.parametrize("password", [b" ~123456", b"x" * 63])
def test_valid_passphrase_boundaries(public_key, password):
    join_payload(RADIO, public_key, password)


@pytest.mark.parametrize(
    "password",
    [
        b"1234567",
        b"x" * 64,
        b"eight\x00chars",
        b"eight\nchars",
        b"eight\x7fchars",
        "smart’quote".encode(),
        "hidden\u00a0space".encode(),
    ],
)
def test_invalid_passphrase_stops_before_join(public_key, password):
    with pytest.raises(Problem, match="passphrase"):
        join_payload(RADIO, public_key, password)


@pytest.mark.parametrize("bad", ["", "01:00:00:00:00:01", "00:00:00:00:00:00", "02:0011:22:33:44"])
def test_reject_malformed_or_group_addresses(bad):
    with pytest.raises(Problem):
        mac(bad)


def test_flat_camera_read_response(monkeypatch):
    async def run():
        async with Camera("192.0.2.1", 443, "fixture") as cam:

            async def reply(body, retry):
                (query,) = body["params"]["requests"]
                if query["method"] == "getDeviceInfo":
                    info = {"device_model": "C500", "mac": "02-00-00-00-00-10"}
                else:
                    info = {"link_type": "wireless", "ssid": "Garden"}
                return {"error_code": 0, "result": {"responses": [{"result": info}]}}

            monkeypatch.setattr(cam.transport, "send", reply)
            result = await cam.status()
            assert result.ssid == "Garden" and result.mac == "02:00:00:00:00:10"

    asyncio.run(run())


def test_login_failure_stops_instead_of_polling(monkeypatch):
    async def run():
        async with Camera("192.0.2.1", 443, "fixture") as cam:

            async def refused(body, retry):
                raise Exception("Invalid authentication data fixture-password")

            monkeypatch.setattr(cam.transport, "send", refused)
            with pytest.raises(Rejected, match="login refused") as caught:
                await cam.status()
            assert "fixture-password" not in str(caught.value)

    asyncio.run(run())
