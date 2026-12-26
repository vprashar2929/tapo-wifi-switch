import asyncio
import base64
import json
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
        self.info = dict(mac=CAM, device_model="C100", hw_version="4.0", sw_version="1.9.1")
        self.network = SOURCE
        self.ap = dict(ssid=TARGET, bssid=AP, auth=4, encryption=3, rssi=2)
        self.rows = [self.ap]
        self.key = public_key
        self.calls = []
        self.prompts = []
        self.lost_reply = False
        self.rejection = 0
        self.after = TARGET

    @property
    def joins(self):
        return [r for r in self.calls if r["method"] == "connectAp"]

    async def send(self, body, *, retry):
        self.calls.append(body)
        method = body["method"]
        assert retry == (camera.MAX_LOGIN_RETRIES if method == "connectAp" else 0)
        if method == "multipleRequest":
            (query,) = body["params"]["requests"]
            if query["method"] == "getDeviceInfo":
                data = {"device_info": {"basic_info": self.info.copy()}}
            else:
                assert query["method"] == "getConnectionType"
                data = {"ssid": self.network, "link_type": "wifi"}
            return {"error_code": 0, "result": {"responses": [{"error_code": 0, "result": data}]}}
        if method == "scanApList":
            return {
                "error_code": 0,
                "result": {
                    "onboarding": {
                        "scan": {
                            "ap_list": self.rows,
                            "public_key": self.key,
                        }
                    }
                },
            }
        assert method == "connectAp"
        if self.rejection:
            return {"error_code": self.rejection, "detail": ADMIN}
        self.network = self.after
        if self.lost_reply:
            raise ConnectionError(f"{WIFI} {ADMIN} session-private")
        return {"error_code": 0}


@pytest.fixture
def cam(public_key, monkeypatch):
    fake = Fake(public_key)

    def prompt(label):
        fake.prompts.append(label)
        return WIFI if "Wi-Fi" in label else ADMIN

    async def skip_delay(_):
        pass

    async def send(self, body, retry):
        assert self.host == IP and self.password == ADMIN
        return await fake.send(body, retry=retry)

    monkeypatch.setattr(camera._LocalTransport, "send", send)
    monkeypatch.setattr(cli.getpass, "getpass", prompt)
    monkeypatch.setattr(asyncio, "sleep", skip_delay)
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


@pytest.mark.parametrize("disconnected", [False, True])
def test_apply_single_join_and_read_back(cam, capsys, disconnected):
    cam.lost_reply = disconnected
    assert cli.main(LIVE) == 0
    (join,) = cam.joins
    assert join["terminal_uuid"] == next(
        r["terminal_uuid"] for r in cam.calls if r["method"] == "scanApList"
    )
    assert isinstance(join["request_time_milis"], int)
    params = join["params"]["onboarding"]["connect"]
    assert params["unique_key"] == 1 and params["ssid"] == TARGET
    assert wifi.mac(params["bssid"]) == AP
    assert len(base64.b64decode(params["password"], validate=True)) == 256
    assert WIFI not in json.dumps(cam.calls)
    output = capsys.readouterr()
    assert "Verified" in output.out
    for secret in (ADMIN, WIFI, "session-private", params["password"]):
        assert secret not in output.out + output.err


def test_c500_empty_scan(cam, monkeypatch, capsys):
    cam.info.update(device_model="C500", hw_version="1.0", sw_version="1.3.7")
    cam.rows = []

    def nmcli(cmd, **kwargs):
        assert cmd[:2] == ["nmcli", "--terse"] and "wlan0" in cmd and "list" in cmd
        return SimpleNamespace(stdout=f"2422 MHz:WPA2:{AP}:{TARGET}\n")

    monkeypatch.setattr(wifi.subprocess, "run", nmcli)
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


def test_ack_is_not_verification(cam, monkeypatch, capsys):
    cam.after = SOURCE
    ticks = iter([0, 0, 0, 120])
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    assert cli.main(LIVE) == 4
    assert len(cam.joins) == 1 and "unverified" in capsys.readouterr().err


def test_different_device_after_switch(cam, monkeypatch):
    orig = cam.send

    async def changed(body, *, retry):
        if cam.joins:
            cam.info["mac"] = "02:00:00:00:00:30"
        return await orig(body, retry=retry)

    monkeypatch.setattr(cam, "send", changed)
    assert cli.main(LIVE) == 4
    assert len(cam.joins) == 1


@pytest.mark.parametrize("change", ["camera", "source", "target", "security", "key"])
def test_change_during_confirmation_stops_join(cam, monkeypatch, change):
    def prompt(label):
        if "Wi-Fi" in label:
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
    assert cli.main(LIVE) == 2
    assert not cam.joins


@pytest.mark.parametrize("arg", ["--expect-mac", "--from-ssid", "--bssid"])
def test_noninteractive_needs_all_guards(cam, arg):
    cmd = LIVE.copy()
    idx = cmd.index(arg)
    del cmd[idx : idx + 2]
    assert cli.main(cmd) == 2
    assert not cam.calls and not cam.prompts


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
