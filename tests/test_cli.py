import base64
import json
import signal
from types import SimpleNamespace

import pytest

from tapo_wifi import camera, cli, wifi

CAM = "02:00:00:00:00:10"
AP = "02:00:00:00:00:20"
IP = "192.0.2.10"
SOURCE = "Old network"
TARGET = "Garden: east"
ADMIN = "synthetic-admin-password"
WIFI = "synthetic-wifi-password"
SWITCH = ["switch", IP, "--ssid", TARGET]
LIVE = [*SWITCH, "--apply", "--bssid", AP]
C310 = [*SWITCH, "--experimental-c310"]
C310_FW = "1.3.16 Build 240909 Rel.39242n(4555)"


class Fake:
    def __init__(self, public_key):
        self.info = dict(mac=CAM, device_model="C100")
        self.device = {"device_info": {"basic_info": self.info}}
        self.network = SOURCE
        self.ap = dict(ssid=TARGET, bssid=AP, auth=4, encryption=3, rssi=3)
        self.rows = [self.ap]
        self.key = public_key
        self.calls = []
        self.prompts = []
        self.lost_reply = False
        self.scan_error = 0
        self.rejection = 0
        self.after = TARGET
        self.after_mac = CAM

    @property
    def joins(self):
        return [r for r in self.calls if r["method"] in ("connectAp", "do")]

    async def send(self, body, retry):
        self.calls.append(body)
        method = body["method"]
        assert retry == (camera.MAX_LOGIN_RETRIES if method in ("connectAp", "do") else 0)
        if method == "multipleRequest":
            (query,) = body["params"]["requests"]
            if query["method"] == "getDeviceInfo":
                reply = {"error_code": 0, "result": self.device}
            else:
                assert query["method"] == "getConnectionType"
                reply = {"result": {"ssid": self.network, "link_type": "wifi"}}
            return {"error_code": 0, "result": {"responses": [reply]}}
        if method == "scanApList":
            if self.scan_error:
                return {"error_code": self.scan_error}
            scan = {"ap_list": self.rows, "public_key": self.key}
            return {"error_code": 0, "result": {"onboarding": {"scan": scan}}}
        assert method in ("connectAp", "do")
        if self.rejection:
            return {"error_code": self.rejection, "detail": ADMIN}
        self.network = self.after
        self.info["mac"] = self.after_mac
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

    monkeypatch.setattr(camera._LocalTransport, "send", send)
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
        assert "encryption check" in out


@pytest.mark.parametrize("command", [["scan", IP], LIVE])
@pytest.mark.parametrize("error, code", [(-40105, 3), (0, 2)])
def test_adapter_cannot_replace_setup_key(cam, command, error, code, monkeypatch, capsys):
    cam.scan_error = error
    cam.rows = []
    cam.key = ""
    monkeypatch.setattr(wifi.subprocess, "run", lambda *_a, **_kw: pytest.fail("adapter scan"))
    assert cli.main([*command, "--interface", "wlan0"]) == code
    out = capsys.readouterr()
    assert "setup key" in out.err and "--interface" in out.err
    if error:
        assert "unsupported" in out.err and "scanApList" in out.err and "-40105" in out.err
    assert not cam.joins and len(cam.prompts) == 1


def test_lost_reply_verifies_without_resending(cam, capsys):
    cam.lost_reply = True
    assert cli.main(LIVE) == 0
    (join,) = cam.joins
    assert join["terminal_uuid"] == next(
        r["terminal_uuid"] for r in cam.calls if r["method"] == "scanApList"
    )
    assert isinstance(join["request_time_milis"], int)
    params = join["params"]["onboarding"]["connect"]
    assert cam.ap.items() <= params.items()
    assert params["unique_key"] == 1
    assert len(base64.b64decode(params["password"], validate=True)) == 256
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


@pytest.mark.parametrize("error", [-40209, -40105])
def test_explicit_rejection_no_retry(cam, capsys, error):
    cam.rejection = error
    assert cli.main(LIVE) == 3
    result = capsys.readouterr()
    assert len(cam.joins) == 1 and str(error) in result.err and "connectAp" in result.err
    assert ("unsupported" in result.err) == (error == -40105)
    assert ADMIN not in result.err


@pytest.mark.parametrize("ssid, mac", [(SOURCE, CAM), (TARGET, "02:00:00:00:00:30")])
def test_verification_requires_target_and_original_camera(cam, monkeypatch, capsys, ssid, mac):
    cam.after = ssid
    cam.after_mac = mac
    ticks = iter([0, 0, 0, 120])
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    assert cli.main(LIVE) == 4
    assert len(cam.joins) == 1 and "unverified" in capsys.readouterr().err


@pytest.mark.parametrize("change", ["camera", "source", "target", "security", "key", "ctrl-c"])
def test_change_during_confirmation_stops_join(cam, monkeypatch, change):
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
            if change == "security":
                cam.ap["auth"] = 0
            if change == "key":
                cam.key = "missing"
            return WIFI
        return ADMIN

    monkeypatch.setattr(cli.getpass, "getpass", prompt)
    assert cli.main(LIVE) == (130 if change == "ctrl-c" else 2)
    assert not cam.joins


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
    cam.rows.append(dict(cam.ap, bssid="02:00:00:00:00:22"))
    assert cli.main(SWITCH) == 2
    assert cli.main(LIVE) == 0
    assert len(cam.joins) == 1


def test_c310_requires_opt_in_and_verifies_without_scan_or_retry(cam, capsys):
    cam.info.update(device_model="C310", hw_version="1.0", sw_version=C310_FW)
    assert cli.main([*SWITCH, "--apply"]) == 3
    assert cli.main(C310) == 0
    assert len(cam.prompts) == 2 and not cam.joins

    cam.lost_reply = True
    assert cli.main([*C310, "--apply"]) == 0
    assert cam.joins == [
        {"method": "do", "wlan": {"change_sta_connect_config": {"ssid": TARGET, "pwd": WIFI}}}
    ]
    assert all(call["method"] != "scanApList" for call in cam.calls)
    output = capsys.readouterr()
    assert "Verified" in output.out and "Experimental" in output.out
    assert WIFI not in output.out + output.err


@pytest.mark.parametrize(
    "model, hw, fw, code",
    [
        ("C100", "2.0", "1.3.17 Build 260112 Rel.58277n(4555)", 3),
        ("C200", "1.0", "1.3.17 Build 260112 Rel.54862n(4555)", 3),
        ("C310", "2.0", C310_FW, 2),
        ("C310", "1.0", "1.3.16 Build 240909 Rel.39243n(4555)", 2),
        ("C300", "1.0", C310_FW, 2),
    ],
)
def test_switch_build_limits(cam, model, hw, fw, code):
    cam.info.update(device_model=model, hw_version=hw, sw_version=fw)
    if code == 3:
        assert cli.main(LIVE) == 3
    assert cli.main([*C310, "--apply"]) == code
    assert all("Wi-Fi" not in label for label in cam.prompts)
    assert all(call["method"] == "multipleRequest" for call in cam.calls)
