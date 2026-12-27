# Tapo Wi-Fi Switch

Move a compatible Tapo camera to another Wi-Fi network from your computer without requesting a factory reset or removing the camera from your Tapo account.

**Experimental.** Earlier scripts moved a C100 V4 and a C500 V1. The packaged CLI's live switch has only been tested on simulated cameras. A failed switch can leave a camera offline, so keep the old network running and make sure you can get to the camera. If the Tapo app offers [Switch Wi-Fi](https://www.tp-link.com/us/support/faq/5247/) for your model, use that instead.

[python-kasa](https://github.com/python-kasa/python-kasa) has a similar `kasa wifi join` command. Use this tool if you need to pick a specific access point, confirm that the camera moved, or switch a camera whose own Wi-Fi scan comes back empty.

## Install

With Python 3.11 or newer and [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/vprashar2929/tapo-wifi-switch
```

`pipx install` works with the same URL.

## Switch a camera

```sh
tapo-wifi status 192.0.2.10
tapo-wifi scan 192.0.2.10
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi'
```

Each command asks for the camera's admin password. The tested cameras use the Tapo account password here. RTSP and ONVIF use a separate camera account. If login fails, try turning on **Tapo Lab > Third-Party Compatibility** in the Tapo app. The camera's certificate isn't verified, so use a network you trust.

`switch` is a dry run until you add `--apply`. Check the camera MAC address and access point it prints. If several access points share the name, choose one with `--bssid`. A dry run can't test the Wi-Fi password, so try it on another device first.

```sh
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --apply
```

You confirm by typing the camera's MAC address, then enter the Wi-Fi password. The tool sends the change once, then checks the same IP address for about 90 seconds (`--wait`). If the camera gets a new IP address, the tool can't confirm the switch and exits with code 4, even if it worked.

## Cameras with an empty scan

If the camera supplies a usable setup key but finds no networks, the tool can read the access point's details from a nearby Linux Wi-Fi adapter with NetworkManager. Find the adapter's name with `nmcli device status`.

```sh
tapo-wifi scan 192.0.2.10 --interface wlan0
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --interface wlan0 --bssid 02:00:00:00:00:20
```

The adapter only scans and never joins the network. It may see access points the camera can't reach, so check the signal where the camera is mounted.

## Experimental C310 V1 switch

The CLI limits `--experimental-c310` to the C310 V1 running `1.3.16 Build 240909 Rel.39242n(4555)`. This build rejects scans. In a separate live test, the camera acknowledged `change_sta_connect_config` with its **existing** credentials. A move to a different SSID and recovery from a failed join remain unverified.

```sh
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --experimental-c310
```

This preview checks the camera and SSID format. It cannot check coverage, band, security or password. The camera selects the access point, so omit `--interface` and `--bssid`. The CLI skips the write if the SSID already matches.

**Have physical access before adding `--apply`.** The camera can save the new credentials before reconnecting. This method sends the password inside the encrypted camera session without a separate setup key. It uses the same MAC confirmation, single submission and connection checks as a regular switch.

## Compatibility

Run `tapo-wifi scan CAMERA_IP` to check your camera. It lists networks and tests password encryption locally with dummy data. A missing or unusable key stops the check with exit code 2, even if networks are visible. A pass means you can try a dry run. Only a verified switch confirms that the camera joined.

| Camera | Hardware | Tested firmware | Wi-Fi switching |
| --- | --- | --- | --- |
| C100 | V2 | 1.3.17 Build 260112 Rel.58277n(4555) | **Unsupported** |
| C100 | V4 | 1.9.1 | Camera scan and key |
| C110 | V2 | 1.5.4 | Camera scan and key |
| C200 | V1 | 1.3.17 Build 260112 Rel.54862n(4555) | **Unsupported** |
| C210 | V3 | 1.4.1 | Camera scan and key |
| C230 | V1 | 1.9.1 | Camera key, Linux adapter scan |
| C310 | V1 | 1.3.16 Build 240909 Rel.39242n(4555) | [Experimental, same SSID only tested](#experimental-c310-v1-switch) |
| C500 | V1 | 1.3.7 | Camera key, Linux adapter scan |
| C530WS | V2 | 1.4.1 | Camera scan and key |

The two **unsupported** builds rejected `scanApList` and `connectAp` with `-40105`, and the C310 action with `-40106`. On these exact builds, a switch to a different SSID exits with code 3 before the Wi-Fi password prompt. `status` remains available. A local adapter cannot supply a missing setup key. After a firmware update, run `tapo-wifi scan CAMERA_IP` again.

The new network must be 2.4 GHz, WPA2-Personal and not hidden, with a password of 8 to 63 printable ASCII characters.

## If the camera doesn't come back

- Look for its MAC address in your router's DHCP leases. If it has a new IP address, run `tapo-wifi status NEW_IP --expect-mac CAMERA_MAC`.
- If it's still on the old network, check the new network's password and signal before trying again.
- If it's on neither network, power-cycle it with the old network running. If that fails, follow TP-Link's reset instructions.

## Development

```sh
uv run --locked pytest -q
uv run --locked ruff check src tests
uv run --locked ruff format --check src tests
```

Tests use simulated cameras and block network access. PyTapo is pinned because `camera.py` overrides its private methods to stop it resending a switch or using its older login. Recheck those overrides before upgrading it.

## Credits and license

Built on [PyTapo](https://github.com/JurajNyiri/pytapo). The scan-based switch request follows [python-kasa](https://github.com/python-kasa/python-kasa/blob/0.13.0/kasa/smartcam/smartcamdevice.py#L362-L379), with the `unique_key` field from [AutoMas0n's C200 script](https://github.com/AutoMas0n/orangepi5/blob/5b8d57991a8f94802f47f4b64c95a80d4ec05e11/docker/homeassistant/tapo-c200/network/migrate-wifi.py#L109).

[MIT licensed](LICENSE). PyTapo also installs python-kasa, which is GPL-3.0-or-later. Not affiliated with TP-Link.
