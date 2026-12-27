import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest
import requests
from pytapo.const import EncryptionMethod

from tapo_wifi.camera import Camera, Rejected, Unavailable
from tapo_wifi.wifi import AccessPoint, Problem, Scan, choose, join_payload, local_networks, mac

BSSID = "02:00:00:00:11:22"
RADIO = AccessPoint("Garden", BSSID, 4, 3, 2)


@pytest.fixture
def camera():
    cam = Camera("192.0.2.1", 443, "fixture")
    yield cam
    asyncio.run(cam.transport.close())


def response(body):
    reply = requests.Response()
    reply.status_code = 200
    reply._content = json.dumps(body).encode()
    return reply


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
def test_incomplete_login_sends_only_probes(camera, monkeypatch, replies, message):
    http = Mock(side_effect=[response(reply) for reply in replies])
    monkeypatch.setattr(requests.Session, "request", http)
    with pytest.raises(Problem, match=message):
        asyncio.run(camera.status())
    assert http.call_count == len(replies)
    for call in http.call_args_list:
        probe = json.loads(call.kwargs["data"])
        assert probe["method"] == "login"
        assert set(probe["params"]) == {"username", "cnonce", "encrypt_type"}


def test_login_failure_hides_credentials(camera, monkeypatch):
    refused = AsyncMock(side_effect=Exception("Invalid authentication data fixture-password"))
    monkeypatch.setattr(camera.transport, "send", refused)
    with pytest.raises(Rejected, match="login refused") as caught:
        asyncio.run(camera.status())
    assert "fixture-password" not in str(caught.value)


@pytest.fixture
def logged_in(camera, monkeypatch):
    transport = camera.transport

    def login():
        transport.stok = "mock-session"
        transport.isSecureConnectionCached = True
        transport.passwordEncryptionMethod = EncryptionMethod.SHA256
        transport.cnonce = "fixture"
        transport.seq = 1
        transport.lsk = transport.ivb = bytes(16)

    monkeypatch.setattr(transport, "_refreshStok", login)
    return camera


def test_expired_session_retries_read(logged_in, monkeypatch):
    expired = response({"error_code": -40401})
    success = response({"error_code": 0, "result": {"onboarding": {"ap_list": []}}})
    monkeypatch.setattr(requests.Session, "request", Mock(side_effect=[expired, success]))
    assert asyncio.run(logged_in.scan()).networks == ()


@pytest.mark.parametrize("outcome", ["reset", "invalid-json", "expired", "c310-reset"])
def test_pytapo_cannot_replay_join(logged_in, monkeypatch, outcome):
    sent = []

    def http(self, method, url, **kwargs):
        sent.append((self, url, kwargs))
        if outcome in ("reset", "c310-reset"):
            raise requests.ConnectionError(ConnectionResetError(104, "Connection reset by peer"))
        reply = response({"error_code": -40401})
        if outcome == "invalid-json":
            reply._content = b"{"
        return reply

    monkeypatch.setattr(requests.Session, "request", http)
    params = {"onboarding": {"connect": {"ssid": "Garden"}}}
    with pytest.raises(Rejected if outcome == "expired" else Unavailable):
        if outcome == "c310-reset":
            asyncio.run(logged_in.join_c310("Garden", b"fixture-wifi"))
        else:
            asyncio.run(logged_in.join(params))
    ((session, url, request),) = sent
    assert json.loads(request["data"])["method"] == "securePassthrough"
    assert "fixture-wifi" not in request["data"]
    assert session.trust_env is False
    assert request["allow_redirects"] is False
    assert session.get_adapter(url).max_retries.total == 0


def test_local_scan_guards():
    empty = Scan.parse({"onboarding": {"ap_list": []}})
    with pytest.raises(Problem, match="Empty"):
        choose(empty, "Garden", BSSID, None)
    with pytest.raises(Problem, match="Empty"):
        choose(empty, "Garden", None, "wlan0")
    with pytest.raises(Problem, match="not found"):
        choose(Scan((RADIO,), ""), "Another", BSSID, "wlan0")
    with pytest.raises(Problem, match="interface"):
        local_networks("--help")


@pytest.mark.parametrize("block", [{"ap_list": None}, {"ap_list": [{}]}])
def test_malformed_scan_is_not_empty(block):
    with pytest.raises(Problem):
        Scan.parse({"onboarding": block})


@pytest.mark.parametrize("password", [b" ~123456", b"x" * 63])
def test_valid_passphrase_boundaries(public_key, password):
    join_payload(RADIO, public_key, password)


@pytest.mark.parametrize(
    "password",
    [b"x" * 7, b"x" * 64, b"eight\x1fchars", b"eight\x7fchars", "hidden\u00a0space".encode()],
)
def test_invalid_passphrase_stops_before_join(public_key, password):
    with pytest.raises(Problem, match="passphrase"):
        join_payload(RADIO, public_key, password)


@pytest.mark.parametrize("bad", ["01:00:00:00:00:01", "00:00:00:00:00:00", "02:0011:22:33:44"])
def test_reject_malformed_or_group_addresses(bad):
    with pytest.raises(Problem):
        mac(bad)
