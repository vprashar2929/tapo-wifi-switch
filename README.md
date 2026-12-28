# Tapo Wi-Fi Switch

Move a Tapo camera to another Wi-Fi network from your computer, without a factory reset. The camera stays in your Tapo account. Some cameras can't do this, so check [Compatibility](#compatibility) first.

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

`switch` is a dry run until you add `--apply`. Check the camera MAC address and access point it prints. If several access points share the name, choose one with `--bssid`. A camera that's already on that network isn't moved to another of its access points. A dry run can't test the Wi-Fi password, so try it on another device first.

```sh
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --apply
```

You confirm by typing the camera's MAC address, then enter the Wi-Fi password. The tool sends the change once, then checks the same IP address for about 90 seconds (`--wait`) until the camera reports the new network's name. If the camera gets a new IP address, the tool can't confirm the switch and exits with code 4, even if it worked.

## Cameras with an empty scan

If the camera supplies a usable setup key but finds no networks, the tool can read the access point's details from a nearby Linux Wi-Fi adapter with NetworkManager. Find the adapter's name with `nmcli device status`.

```sh
tapo-wifi scan 192.0.2.10 --interface wlan0
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --interface wlan0 --bssid 02:00:00:00:00:20
```

The adapter only scans and never joins the network. It may see access points the camera can't reach, so check the signal where the camera is mounted.

## Compatibility

`tapo-wifi scan CAMERA_IP` checks a camera without changing anything. It lists the networks the camera sees and tests that the camera's key can encrypt a Wi-Fi password. "Scan OK" means a camera passed that check, not that this CLI has switched it.

| Camera | Hardware | Firmware | Result |
| --- | --- | --- | --- |
| C100 | V2 | 1.3.17 | **Unsupported** |
| C100 | V4 | 1.9.1 | Scan OK |
| C110 | V2 | 1.5.4 | Scan OK |
| C200 | V1 | 1.3.17 | **Unsupported** |
| C210 | V3 | 1.4.1 | Scan OK |
| C230 | V1 | 1.9.1 | Scan OK with `--interface` |
| C310 | V1 | 1.3.16 | **Unsupported** |
| C500 | V1 | 1.3.7 | Scan OK with `--interface` |
| C530WS | V2 | 1.4.1 | Scan OK |

Unsupported cameras reject the scan, usually with error `-40105`, and `--interface` can't work around that. Older firmware may scan but send no setup key. Either way, update the camera's firmware and scan again. For a missing key, you can also try `kasa wifi join`, which falls back to TP-Link's built-in key.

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

Built on [PyTapo](https://github.com/JurajNyiri/pytapo). The switch request follows [python-kasa](https://github.com/python-kasa/python-kasa/blob/0.13.0/kasa/smartcam/smartcamdevice.py#L362-L379), with the `unique_key` field from [AutoMas0n's C200 script](https://github.com/AutoMas0n/orangepi5/blob/5b8d57991a8f94802f47f4b64c95a80d4ec05e11/docker/homeassistant/tapo-c200/network/migrate-wifi.py#L109).

[MIT licensed](LICENSE). PyTapo also installs python-kasa, which is GPL-3.0-or-later. Not affiliated with TP-Link.
