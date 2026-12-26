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
LIVE = [*SWITCH, "--apply", "--yes", "--expect-mac", CAM, "--from-ssid", SOURCE, "--bssid", AP]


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
        self.rejection = 0
        self.after = TARGET
        self.after_mac = CAM

    @property
    def joins(self):
        return [r for r in self.calls if r["method"] == "connectAp"]

    async def send(self, body, retry):
        self.calls.append(body)
        method = body["method"]
        assert retry == (camera.MAX_LOGIN_RETRIES if method == "connectAp" else 0)
        if method == "multipleRequest":
            (query,) = body["params"]["requests"]
            if query["method"] == "getDeviceInfo":
                reply = {"error_code": 0, "result": self.device}
            else:
                assert query["method"] == "getConnectionType"
                reply = {"result": {"ssid": self.network, "link_type": "wifi"}}
            return {"error_code": 0, "result": {"responses": [reply]}}
        if method == "scanApList":
            scan = {"ap_list": self.rows, "public_key": self.key}
            return {"error_code": 0, "result": {"onboarding": {"scan": scan}}}
        assert method == "connectAp"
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
    return fake


@pytest.mark.parametrize("command", [["status", IP], ["scan", IP], SWITCH])
def test_preview_and_read_commands(cam, command, capsys):
    assert cli.main(command) == 0
    assert len(cam.prompts) == 1
    assert not cam.joins
    out = capsys.readouterr().out
    assert SOURCE in out and CAM in out
    if command == SWITCH:
        assert "Dry run passed" in out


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


def test_encoded_source_and_readback(cam, capsys):
    cam.network = base64.b64encode(SOURCE.encode()).decode()
    cam.after = base64.b64encode(TARGET.encode()).decode()
    assert cli.main(LIVE) == 0
    assert len(cam.joins) == 1 and "Verified" in capsys.readouterr().out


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
    assert len(cam.joins) == 1 and "-40209" in result.err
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


@pytest.mark.parametrize("arg", ["--expect-mac", "--from-ssid", "--bssid"])
def test_noninteractive_needs_all_guards(cam, arg):
    cmd = LIVE.copy()
    idx = cmd.index(arg)
    del cmd[idx : idx + 2]
    assert cli.main(cmd) == 2
    assert not cam.calls and not cam.prompts


@pytest.mark.parametrize("arg, wrong", [("--expect-mac", AP), ("--from-ssid", "Wrong network")])
def test_noninteractive_rejects_mismatch(cam, arg, wrong):
    cmd = LIVE.copy()
    cmd[cmd.index(arg) + 1] = wrong
    assert cli.main(cmd) == 2
    assert not cam.joins and len(cam.prompts) == 1


@pytest.mark.parametrize("typed", ["", "02:00:00:00:00:11", CAM])
def test_interactive_confirmation(cam, typed, monkeypatch):
    monkeypatch.setattr(cli.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _: typed)
    assert cli.main([*SWITCH, "--apply"]) == (0 if typed == CAM else 2)
    assert len(cam.joins) == int(typed == CAM)


def test_ambiguous_name_needs_bssid(cam):
    cam.rows.append(dict(cam.ap, bssid="02:00:00:00:00:22"))
    assert cli.main(SWITCH) == 2
    assert cli.main(LIVE) == 0
    assert len(cam.joins) == 1


def test_file_inputs(cam, tmp_path):
    args = LIVE.copy()
    for key, pw in (("camera", ADMIN), ("wifi", WIFI)):
        file = tmp_path / key
        file.write_text(pw + "\n")
        file.chmod(0o600)
        args.extend([f"--{key}-password-file", str(file)])
    assert cli.main(args) == 0
    assert not cam.prompts


@pytest.mark.skipif(cli.os.name != "posix", reason="Unix file mode check")
def test_reject_public_password_file(cam, tmp_path):
    path = tmp_path / "insecure"
    path.write_text(ADMIN)
    path.chmod(0o644)
    assert cli.main([*SWITCH, "--camera-password-file", str(path)]) == 2
    assert not cam.calls
