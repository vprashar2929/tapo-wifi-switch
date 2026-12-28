import asyncio
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from pytapo.const import EncryptionMethod
from pytapo.transport.pytapo.pytapo import pyTapo
from urllib3.exceptions import ProtocolError

from tapo_wifi.camera import Camera, LoginRefused, Rejected, Status, Unavailable
from tapo_wifi.wifi import AccessPoint, Problem, Scan, choose, join_payload, local_networks, mac

BSSID = "02:00:00:00:11:22"
RADIO = AccessPoint("Garden", BSSID, 4, 3, 2)


@pytest.fixture
def camera():
    cam = Camera("192.0.2.1", 443, "fixture")
    yield cam
    asyncio.run(cam.transport.close())


def response(body, status=200):
    reply = requests.Response()
    reply.status_code = status
    if isinstance(body, Exception):
        reply.raw = SimpleNamespace(stream=Mock(side_effect=body))
    else:
        reply._content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return reply


@pytest.mark.parametrize(
    "replies, message",
    [
        ([{}], "did not offer"),
        ([{"error_code": -40211}], "did not offer"),
        ([{"error_code": -40401, "data": {"code": -40404, "sec_left": 1685}}], "locked it"),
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
    with pytest.raises(LoginRefused, match=message):
        asyncio.run(camera.status())
    assert http.call_count == len(replies)
    for call in http.call_args_list:
        probe = json.loads(call.kwargs["data"])
        assert probe["method"] == "login"
        assert set(probe["params"]) == {"username", "cnonce", "encrypt_type"}


@pytest.mark.parametrize("login", [{"seq": 1}, {"stok": "mock-session"}])
def test_login_needs_a_token_and_encryption(camera, monkeypatch, login):
    # Without both, PyTapo logs in before every request or skips encryption.
    transport = camera.transport
    monkeypatch.setattr(transport, "_refreshStok", lambda: vars(transport).update(login))
    with pytest.raises(LoginRefused, match="encrypted session"):
        asyncio.run(camera.status())


@pytest.fixture
def offer(camera, monkeypatch):
    monkeypatch.setattr(camera.transport, "_validateDeviceConfirm", lambda *_: True)
    monkeypatch.setattr(camera.transport, "_getHashedPassword", lambda: "hash")
    data = {"encrypt_type": ["3"], "nonce": "1", "device_confirm": "1"}
    return response({"error_code": -40413, "result": {"data": data}})


@pytest.mark.parametrize(
    "offers, status, body, message",
    [
        (0, 401, {"error_code": -60502}, "did not offer"),
        (1, 401, {"error_code": -60502}, "login refused"),
        (2, 429, {"error_code": -40411, "result": {"stok": ""}}, "login refused"),
        (2, 200, {"error_code": -40401, "result": {"data": {"code": -40411}}}, "login refused"),
        (2, 200, {"error_code": 0, "result": None}, "login refused"),
        (2, 200, {"error_code": 0, "result": {"stok": "", "start_seq": 1}}, "encrypted session"),
        (2, 401, b"", "login refused"),
        (2, 429, ProtocolError("cut off"), "login refused"),
    ],
)
def test_refused_login_is_not_repeated(camera, monkeypatch, offer, offers, status, body, message):
    http = Mock(side_effect=[offer] * offers + [response(body, status)] * 2)
    monkeypatch.setattr(requests.Session, "request", http)
    with pytest.raises(LoginRefused, match=message):
        asyncio.run(camera.status())
    assert http.call_count == offers + 1
    # Without streaming, requests reports an unreadable body as a lost reply.
    assert all(call.kwargs.get("stream") for call in http.call_args_list[1:])


@pytest.mark.parametrize(
    "offers, status, body",
    [
        (0, 503, b""),
        (1, 200, b""),
        (2, 200, b'{"error_code":'),
        (2, 200, b"null"),
        (2, 200, ProtocolError("cut off")),
    ],
)
def test_damaged_login_reply_is_repeated(camera, monkeypatch, offer, offers, status, body):
    session = response({"error_code": 0, "result": {"stok": "mock-session", "start_seq": 1}})
    http = Mock(side_effect=[offer] * offers + [response(body, status), offer, offer, session])
    monkeypatch.setattr(requests.Session, "request", http)
    asyncio.run(camera.transport.authenticate())
    assert camera.transport.stok == "mock-session" and camera.transport.seq == 1


@pytest.mark.parametrize(
    "failure, error", [(Exception, LoginRefused), (ValueError, Unavailable), (OSError, Unavailable)]
)
def test_login_failure_hides_credentials(camera, monkeypatch, failure, error):
    login = Mock(side_effect=failure("Invalid authentication data fixture-password"))
    monkeypatch.setattr(pyTapo, "_refreshStok", login)
    with pytest.raises(error) as caught:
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


@pytest.mark.parametrize("expired", [response({"error_code": -40401}), response(b"", 401)])
def test_only_a_scan_logs_in_again(logged_in, monkeypatch, expired):
    results = [
        {"onboarding": {"ap_list": []}},
        {"responses": [{"result": {"device_model": "C1", "mac": BSSID}}]},
        {"responses": [{"result": {"ssid": "Old"}}]},
        {},
    ]
    replies = [response({"error_code": 0, "result": result}) for result in results]
    http = Mock(side_effect=[expired, *replies])
    monkeypatch.setattr(requests.Session, "request", http)
    login = Mock(side_effect=logged_in.transport._refreshStok)
    monkeypatch.setattr(logged_in.transport, "_refreshStok", login)

    async def scan_and_join():
        await logged_in.scan(Status("C1", "?", "?", BSSID, "Old"))
        await logged_in.join({"onboarding": {}})

    asyncio.run(scan_and_join())
    assert login.call_count == 2 and http.call_count == 5


@pytest.mark.parametrize("outcome", ["reset", "invalid-json", "expired"])
@pytest.mark.parametrize("action", ["status", "join"])
def test_pytapo_cannot_resend_or_log_in_again(logged_in, monkeypatch, action, outcome):
    sent = []

    def http(self, method, url, **kwargs):
        sent.append((self, url, kwargs))
        if outcome == "reset":
            raise requests.ConnectionError(ConnectionResetError(104, "Connection reset by peer"))
        reply = response({"error_code": -40401})
        if outcome == "invalid-json":
            reply._content = b"{"
        return reply

    monkeypatch.setattr(requests.Session, "request", http)
    call = logged_in.status() if action == "status" else logged_in.join({"onboarding": {}})
    with pytest.raises(Rejected if outcome == "expired" else Unavailable) as caught:
        asyncio.run(call)
    assert caught.type is not LoginRefused
    ((session, url, request),) = sent
    assert json.loads(request["data"])["method"] == "securePassthrough"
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


@pytest.mark.parametrize("auth, encryption", [(3, 2), (3, 3), (4, 2), (4, 3)])
def test_wpa2_networks_are_sent_back_as_reported(public_key, auth, encryption):
    ap = AccessPoint("Garden", BSSID, auth, encryption, 2)
    chosen = choose(Scan((ap,), public_key), "Garden", None, None)
    connect = join_payload(chosen, public_key, b"12345678")["onboarding"]["connect"]
    assert (connect["auth"], connect["encryption"]) == (auth, encryption)


@pytest.mark.parametrize("auth, encryption", [(0, 0), (1, 1), (2, 2), (3, 1), (4, 0), (5, 2)])
def test_other_security_types_are_refused(auth, encryption):
    ap = AccessPoint("Garden", BSSID, auth, encryption, 2)
    with pytest.raises(Problem, match="WPA2-Personal"):
        choose(Scan((ap,), ""), "Garden", None, None)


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
