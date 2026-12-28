import base64
import json
import signal
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15

from tapo_wifi import camera, cli, wifi

CAM = "02:00:00:00:00:10"
AP = "02:00:00:00:00:AB"
IP = "192.0.2.10"
SOURCE = "Old network"
TARGET = "Garden: east"
ADMIN = "synthetic-admin-password"
WIFI = "synthetic-wifi-password"
SWITCH = ["switch", IP, "--ssid", TARGET]
LIVE = [*SWITCH, "--apply", "--bssid", AP]


class Fake:
    def __init__(self, public_key):
        self.info = dict(mac=CAM, device_model="C100")
        self.device = {"device_info": {"basic_info": self.info}}
        self.network = SOURCE
        bssid = AP.replace(":", "-").lower()
        self.ap = dict(ssid=TARGET, bssid=bssid, auth=3, encryption=2, rssi=3)
        self.rows = [self.ap]
        self.key = public_key
        self.calls = []
        self.prompts = []
        self.lost_reply = False
        self.scan_error = 0
        self.rejection = 0
        self.after = TARGET
        self.info_after_scan = {}
        self.info_after_join = {}
        self.clock = 0

    @property
    def joins(self):
        return [r for r in self.calls if r["method"] == "connectAp"]

    async def send(self, body, retry):
        self.calls.append(body)
        method = body["method"]
        if retry != (0 if method == "scanApList" else camera.MAX_LOGIN_RETRIES):
            pytest.fail("Only a scan may log in again. Another camera could answer.")
        if method == "multipleRequest":
            (query,) = body["params"]["requests"]
            if query["method"] == "getDeviceInfo":
                reply = {"error_code": 0, "result": self.device}
            else:
                assert query["method"] == "getConnectionType"
                if isinstance(self.network, Exception):
                    raise self.network
                if isinstance(self.network, int):
                    return {"error_code": self.network}
                reply = {"result": {"ssid": self.network, "link_type": "wifi"}}
            return {"error_code": 0, "result": {"responses": [reply]}}
        if method == "scanApList":
            self.info.update(self.info_after_scan)
            if self.scan_error:
                return {"error_code": self.scan_error}
            scan = {"ap_list": self.rows, "public_key": self.key}
            return {"error_code": 0, "result": {"onboarding": {"scan": scan}}}
        assert method == "connectAp"
        if self.rejection:
            return {"error_code": self.rejection, "detail": ADMIN}
        self.network = self.after
        self.info.update(self.info_after_join)
        if self.lost_reply:
            raise ConnectionError(f"{WIFI} {ADMIN} session-private")
        return {"error_code": 0}


@pytest.fixture
def cam(public_key, monkeypatch):
    fake = Fake(public_key)

    def prompt(label):
        fake.prompts.append(label)
        return WIFI if "Wi-Fi" in label else ADMIN

    async def send(self, body, retry):
        assert self.host == IP and self.password == ADMIN
        return await fake.send(body, retry)

    async def close(self):
        fake.calls.append({"method": "close"})

    async def sleep(seconds):
        fake.clock += seconds

    monkeypatch.setattr(camera._LocalTransport, "send", send)
    monkeypatch.setattr(camera._LocalTransport, "close", close)
    monkeypatch.setattr(cli.asyncio, "sleep", sleep)
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: fake.clock))
    monkeypatch.setattr(cli.getpass, "getpass", prompt)
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _: CAM)
    return fake


@pytest.mark.parametrize("command", [["status", IP], ["scan", IP], SWITCH])
def test_preview_and_read_commands(cam, command, capsys):
    assert cli.main(command) == 0
    assert len(cam.prompts) == 1
    assert not cam.joins
    out = capsys.readouterr().out
    assert SOURCE in out and CAM in out and "decodes" not in out
    if command == SWITCH:
        assert "Dry run passed" in out
    if command[0] == "scan":
        assert "setup key is usable" in out and "WPA2-PSK" in out


@pytest.mark.parametrize("command", [["scan", IP], LIVE])
@pytest.mark.parametrize("error, code", [(-40105, 3), (0, 2)])
def test_unsupported_camera_stops_early(cam, command, error, code, monkeypatch, capsys):
    cam.scan_error = error
    cam.rows = []
    cam.key = ""
    monkeypatch.setattr(wifi.subprocess, "run", lambda *_a, **_kw: pytest.fail("adapter scan"))
    assert cli.main([*command, "--interface", "wlan0"]) == code
    assert "this tool cannot switch it" in capsys.readouterr().err
    assert not cam.joins and len(cam.prompts) == 1


def test_scan_lists_networks_even_without_a_setup_key(cam, capsys):
    cam.key = ""
    assert cli.main(["scan", IP]) == 2
    assert TARGET in capsys.readouterr().out


@pytest.mark.parametrize("command", [["scan", IP], SWITCH])
def test_preview_notices_that_another_camera_answered_the_scan(cam, command, capsys):
    cam.info_after_scan = {"mac": "02:00:00:00:00:30"}
    assert cli.main(command) == 2
    output = capsys.readouterr()
    assert "changed during the scan" in output.err and TARGET not in output.out


def test_lost_reply_verifies_without_resending(cam, private_key, capsys):
    cam.lost_reply = True
    assert cli.main(LIVE) == 0
    (join,) = cam.joins
    before_join = [call["method"] for call in cam.calls[: cam.calls.index(join)]]
    assert before_join[-3:] == ["scanApList", "multipleRequest", "multipleRequest"]
    assert join["terminal_uuid"] == next(
        r["terminal_uuid"] for r in cam.calls if r["method"] == "scanApList"
    )
    assert isinstance(join["request_time_milis"], int)
    params = join["params"]["onboarding"]["connect"]
    assert cam.ap.items() <= params.items()
    assert params["unique_key"] == 1
    sealed = base64.b64decode(params["password"], validate=True)
    assert private_key.decrypt(sealed, PKCS1v15()) == WIFI.encode()
    assert WIFI not in json.dumps(cam.calls)
    output = capsys.readouterr()
    assert "Verified" in output.out
    # Non-ASCII output would abort the switch on terminals that cannot print it.
    assert output.out.isascii()
    for secret in (ADMIN, WIFI, "session-private", params["password"]):
        assert secret not in output.out + output.err


def test_c500_empty_scan(cam, monkeypatch, capsys):
    cam.device = {"device_model": "C500", "mac": CAM.replace(":", "-")}
    cam.rows = []
    assert cli.main(["scan", IP]) == 0
    assert "try --interface" in capsys.readouterr().out

    def nmcli(cmd, **kwargs):
        assert cmd[:2] == ["nmcli", "--terse"] and "wlan0" in cmd and "list" in cmd
        return SimpleNamespace(
            stdout=(
                f"5300 MHz:WPA2:{AP}:Wrong band\n"
                f"2412 MHz:WPA2 WPA3:{AP}:Mixed mode\n"
                f"2437 MHz:WPA2 802.1X:{AP}:Enterprise\n"
                f"2452 MHz:--:{AP}:Open\n"
                f"2422 MHz:WPA2:{AP}:{TARGET}\n"
            )
        )

    monkeypatch.setattr(wifi.subprocess, "run", nmcli)
    (ap,) = wifi.local_networks("wlan0")
    assert ap.ssid == TARGET and ap.local
    assert cli.main(["scan", IP, "--interface", "wlan0"]) == 0
    assert TARGET in capsys.readouterr().out
    assert cli.main([*LIVE, "--interface", "wlan0"]) == 0
    assert len(cam.joins) == 1
    assert "coverage is unknown" in capsys.readouterr().out


def test_encoded_ssid_is_decoded_and_verified(cam, capsys):
    cam.network = base64.b64encode(SOURCE.encode()).decode()
    cam.after = base64.b64encode(TARGET.encode()).decode()
    assert cli.main(LIVE) == 0
    out = capsys.readouterr().out
    assert len(cam.joins) == 1 and "Verified" in out
    assert f"(decodes to {SOURCE!r})" in out


@pytest.mark.parametrize("reported", [TARGET, base64.b64encode(TARGET.encode()).decode()])
def test_already_there_is_idempotent(cam, reported, capsys):
    cam.network = reported
    assert cli.main(LIVE) == 0
    assert "Already on" in capsys.readouterr().out
    assert not cam.joins and len(cam.prompts) == 1


def test_explicit_rejection_no_retry(cam, capsys):
    cam.rejection = -40209
    assert cli.main(LIVE) == 3
    result = capsys.readouterr()
    assert len(cam.joins) == 1 and "-40209 for connectAp" in result.err
    assert ADMIN not in result.err


@pytest.mark.parametrize(
    "after, info, reason, seconds",
    [
        (SOURCE, {}, "Last reported network", 12),
        (TARGET, {"mac": "02:00:00:00:00:30"}, "another device", 5),
        (TARGET, {"device_model": "C500"}, "another device", 5),
        (ConnectionError("offline"), {}, "No reliable reply", 12),
        (-40401, {}, "ended this session", 12),
    ],
)
def test_unverified_switch_says_why(cam, capsys, after, info, reason, seconds):
    cam.after = after
    cam.info_after_join = info
    assert cli.main([*LIVE, "--wait", "12"]) == 4
    assert cam.clock == seconds
    err = capsys.readouterr().err
    assert len(cam.joins) == 1 and reason in err and "unverified" in err


@pytest.mark.parametrize(
    "checks, code",
    [
        ([ConnectionError("offline"), -40401, "", TARGET], 0),
        ([camera.LoginRefused("refused"), TARGET], 4),
    ],
)
def test_verification_waits_unless_login_is_refused(cam, monkeypatch, checks, code):
    networks = iter(checks)

    async def next_check(_):
        cam.network = next(networks)

    monkeypatch.setattr(cli.asyncio, "sleep", next_check)
    assert cli.main(LIVE) == code
    assert len(cam.joins) == 1


@pytest.mark.parametrize(
    "change",
    ["camera", "source", "target", "auth", "encryption", "key", "scan source", "ctrl-c"],
)
def test_change_during_confirmation_stops_join(cam, monkeypatch, change):
    radio = wifi.AccessPoint(TARGET, AP, 4, 3, 2, local=True)
    monkeypatch.setattr(wifi, "local_networks", lambda _: (radio,))

    def prompt(label):
        if "Wi-Fi" in label:
            if change == "ctrl-c":
                signal.raise_signal(signal.SIGINT)
            if change == "camera":
                cam.info["mac"] = "02:00:00:00:00:30"
            if change == "source":
                cam.network = "changed"
            if change == "target":
                cam.ap["bssid"] = "02:00:00:00:00:40"
            if change in ("auth", "encryption"):
                cam.ap[change] += 1
            if change == "key":
                cam.key = "missing"
            if change == "scan source":
                cam.rows.clear()
            return WIFI
        return ADMIN

    monkeypatch.setattr(cli.getpass, "getpass", prompt)
    command = [*SWITCH, "--apply", "--interface", "wlan0"]
    assert cli.main(command) == (130 if change == "ctrl-c" else 2)
    assert not cam.joins


def test_change_during_adapter_scan_stops_join(cam, monkeypatch):
    cam.rows = []
    networks = iter([SOURCE, TARGET])

    def adapter_scan(_):
        cam.network = next(networks)
        return (wifi.AccessPoint(TARGET, AP, 4, 3, 2, local=True),)

    monkeypatch.setattr(wifi, "local_networks", adapter_scan)
    assert cli.main([*LIVE, "--interface", "wlan0"]) == 2
    assert not cam.joins and len(cam.prompts) == 2


def test_new_signal_or_access_point_does_not_stop_join(cam, monkeypatch):
    def confirm(_):
        cam.ap["rssi"] = 1
        cam.rows.insert(0, dict(cam.ap, bssid="02:00:00:00:00:22"))
        return CAM

    monkeypatch.setattr("builtins.input", confirm)
    assert cli.main([*SWITCH, "--apply"]) == 0
    (join,) = cam.joins
    assert cam.ap.items() <= join["params"]["onboarding"]["connect"].items()


def test_camera_on_ethernet_is_explained(cam, monkeypatch, capsys):
    replies = AsyncMock(side_effect=[cam.device, {"link_type": "ethernet"}])
    monkeypatch.setattr(camera.Camera, "_read", replies)
    assert cli.main(SWITCH) == 2
    assert "current Wi-Fi connection" in capsys.readouterr().err


def test_expect_mac_rejects_another_camera(cam):
    assert cli.main([*LIVE, "--expect-mac", AP]) == 2
    assert not cam.joins and len(cam.prompts) == 1


def test_live_switch_needs_a_terminal(cam, monkeypatch):
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    assert cli.main(LIVE) == 2
    assert not cam.joins


@pytest.mark.parametrize("typed", ["", "no", "02:00:00:00:00:11", CAM, CAM.replace(":", "-")])
def test_interactive_confirmation(cam, typed, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: typed)
    confirmed = typed.replace("-", ":") == CAM
    assert cli.main([*SWITCH, "--apply"]) == (0 if confirmed else 2)
    assert len(cam.joins) == int(confirmed)
    assert confirmed or "Cancelled" in capsys.readouterr().err


def test_ambiguous_name_needs_bssid(cam):
    cam.rows.insert(0, dict(cam.ap, bssid="02:00:00:00:00:22"))
    assert cli.main(SWITCH) == 2
    assert cli.main(LIVE) == 0
    (join,) = cam.joins
    assert join["params"]["onboarding"]["connect"]["bssid"] == cam.ap["bssid"]
