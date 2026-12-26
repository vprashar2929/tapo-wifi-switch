# Tapo Wi-Fi Switch

Move a configured Tapo camera to another Wi-Fi network using its local control API. The camera stays in its existing Tapo account. You need a computer that can reach the camera's current IP and the camera's admin credentials. The CLI runs independently of Home Assistant and Scrypted.

**Experimental.** A failed switch can leave a camera offline. Keep the original network running and arrange physical access before trying this on a remote or hard-to-reach camera. Prefer the [official Switch Wi-Fi feature](https://www.tp-link.com/us/support/faq/5247/) when your model offers it.

## Install

Use Python 3.11 or newer. From the root of this checkout, install with [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/).

```sh
uv tool install .
tapo-wifi --version
```

With pipx, run `pipx install .`. To try the checkout without installing a global command, run `uv run --locked tapo-wifi --help`.

## Switch one camera

Replace the example IP and network names below. The prompts hide passwords. The first prompt is for the Tapo admin login used by PyTapo. On the tested cameras this was the owner's Tapo account password with the local username `admin`. RTSP and ONVIF use separate camera-account credentials. The new Wi-Fi passphrase is needed only for a live switch.

```sh
tapo-wifi status 192.0.2.10
tapo-wifi scan 192.0.2.10
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi'
```

1. Check the model, current SSID and camera MAC against your own records.
2. Check the target radio. If several access points share the SSID, add `--bssid 02:00:00:00:00:20` to the preview and live command. The BSSID identifies the access point. The camera has its own different MAC.
3. Check the Wi-Fi password separately. A dry run prepares the request with a dummy password and cannot prove coverage or validate the real password.
4. Run the live command. Confirm by typing the camera MAC and enter the Wi-Fi passphrase when prompted.

```sh
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --apply
```

The CLI checks the selected radio and camera again, then sends one standalone `connectAp` request. A brief video interruption is normal. The tool reconnects at the original IP and confirms that the same camera reports the requested SSID. An acknowledgement or disconnect alone is inconclusive. An already connected camera is left alone.

Use `--port` for a nonstandard control port. Supply the actual network name. The CLI compares it with both plain and Base64 status reports. Run `tapo-wifi switch --help` for all options.

## When the camera reports zero networks

Some cameras return an empty list alongside a usable setup key. On Linux, you can explicitly use a nearby Wi-Fi adapter with NetworkManager and `nmcli`. A wired computer with a spare adapter works well.

```sh
nmcli device status
tapo-wifi scan 192.0.2.10 --interface wlan0
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' --interface wlan0 --bssid 02:00:00:00:00:20
```

Verify the password and coverage at the camera location before adding `--apply`. The adapter may see access points the camera cannot reach. The CLI only reads Wi-Fi scan results. It does not connect the computer to the target network, change its routes, create profiles or request sudo.

This fallback requires an empty camera list, an exact SSID and BSSID match, and a 2.4 GHz WPA2-Personal radio observed by NetworkManager. It uses the camera's own setup key. A nonempty camera list always wins. A missing setup key, unsupported security mode or ambiguous target stops the switch.

## Compatibility

Earlier scripts moved both cameras below without a reset. The packaged CLI passed `status` and `scan` on both cameras, including the C500's Linux adapter fallback. Its live join has only been tested with simulated cameras.

| Camera | Hardware | Firmware | Source of target radio data |
| --- | --- | --- | --- |
| Tapo C100 | V4 | 1.9.1 | Camera scan |
| Tapo C500 | V1 | 1.3.7 | Linux Wi-Fi adapter after an empty camera scan |

For the C500 migration, a spare adapter first joined the exact access point to confirm the BSSID and password. The CLI uses the adapter only to scan. Check the password separately.

The CLI requires a directly reachable IPv4 camera with PyTapo's encrypted local login and WPA2-Personal (camera auth 4, encryption 3). Use a 2.4 GHz network and a passphrase of 8–63 printable ASCII characters. WPA3-only, enterprise and open networks are unsupported. Other models, hidden SSIDs, hub children and factory setup are unverified.

## If the camera disappears

- Give it time to reconnect. The default verification window is 90 seconds. Adjust it with `--wait`. A pending network request can take longer.
- Check DHCP leases for the camera MAC. Run `tapo-wifi status NEW_IP --expect-mac CAMERA_MAC` using the actual values. Update integrations that rely on the old IP.
- If it remains on the original SSID, check the target BSSID, coverage, band and password before any new attempt. The tool does not automatically roll back the camera or retry a join.
- If it is unreachable on both networks, keep the original Wi-Fi available, try a power cycle on-site and follow the manufacturer's recovery instructions if needed.
- Verify video and any downstream integrations yourself. An SSID check alone cannot verify recording, a particular access point after roaming, or coverage after you remove a router.

## Automation

Prefer the hidden prompts. For unattended use, provide two private UTF-8 files with one value each. Keep them outside the repository. On POSIX, restrict each file to the owner with `chmod 600`. A single trailing line ending is removed. The CLI does not take passwords as command-line strings.

```sh
tapo-wifi switch 192.0.2.10 --ssid 'Garden WiFi' \
  --from-ssid 'Old WiFi' --expect-mac 02:00:00:00:00:10 \
  --bssid 02:00:00:00:00:20 \
  --camera-password-file "$HOME/.config/tapo/admin.secret" \
  --wifi-password-file "$HOME/.config/tapo/wifi.secret" \
  --apply --yes
```

`--yes` requires all three identity checks and `--apply`. Never put a live command in an automatic retry loop.

| Exit | Meaning |
| --- | --- |
| 0 | Read, preview, already on target, or verified switch |
| 1 | Unexpected failure |
| 2 | Usage, validation, cancellation or preflight failure |
| 3 | Camera rejected a request or login |
| 4 | Switch attempted, outcome unverified |
| 130 | Interrupted |

## Development

```sh
uv sync --locked
uv run --locked pytest -q
uv run --locked ruff check src tests
uv run --locked ruff format --check src tests
uv build
```

Tests use synthetic camera records and block network connections. PyTapo is pinned because the tool controls retry behaviour at both the command and HTTP layers. Recheck both layers before updating it. See [SECURITY.md](SECURITY.md) for safe reporting.

## Credits and license

Built with [PyTapo](https://github.com/JurajNyiri/pytapo) and [cryptography](https://cryptography.io/). python-kasa documents the [standalone requests](https://github.com/python-kasa/python-kasa/blob/0.13.0/kasa/protocols/smartprotocol.py#L93-L99) and [SmartCam payload](https://github.com/python-kasa/python-kasa/blob/0.13.0/kasa/smartcam/smartcamdevice.py#L362-L379). The `unique_key` flag follows [AutoMas0n's C200 experiment](https://github.com/AutoMas0n/orangepi5/blob/5b8d57991a8f94802f47f4b64c95a80d4ec05e11/docker/homeassistant/tapo-c200/network/migrate-wifi.py#L109). The empty-scan method uses a nominal signal category of 2 because the camera supplies no measurement.

Independent community project. No affiliation with TP-Link. This project's code is [MIT licensed](LICENSE). PyTapo also installs python-kasa (GPL-3.0-or-later).
