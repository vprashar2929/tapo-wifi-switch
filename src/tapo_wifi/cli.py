"""Command-line entry point. All operations except switch --apply are read only."""

import argparse
import asyncio
import getpass
import ipaddress
import sys
import time
import warnings
from importlib.metadata import version

from .camera import Camera, Rejected, Status, Unavailable
from .wifi import (
    Problem,
    choose,
    encrypt_password,
    join_payload,
    local_networks,
    mac,
    validate_passphrase,
    validate_ssid,
)

C310_BUILD = ("C310", "1.0", "1.3.16 Build 240909 Rel.39242n(4555)")
UNSUPPORTED_BUILDS = {
    ("C100", "2.0", "1.3.17 Build 260112 Rel.58277n(4555)"),
    ("C200", "1.0", "1.3.17 Build 260112 Rel.54862n(4555)"),
}


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="tapo-wifi", description="Move an existing Tapo camera to another Wi-Fi network."
    )
    root.add_argument(
        "--version", action="version", version="%(prog)s " + version("tapo-wifi-switch")
    )
    commands = root.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("status", "Show camera identity and current SSID"),
        ("scan", "List access points and check the camera's Wi-Fi setup key"),
        ("switch", "Preview a Wi-Fi change, or submit it with --apply"),
    ):
        cmd = commands.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)
        cmd.add_argument("host", metavar="CAMERA_IP", type=ipaddress.IPv4Address)
        cmd.add_argument("--port", type=int, default=443, help="Camera control port (default 443)")
        cmd.add_argument("--expect-mac", help="Require this camera MAC address")
        if name in ("scan", "switch"):
            cmd.add_argument(
                "--interface",
                metavar="IFACE",
                help="Use Linux nmcli only if the camera scan is empty",
            )
        if name == "switch":
            cmd.add_argument("--ssid", required=True, help="Exact target Wi-Fi name")
            cmd.add_argument(
                "--bssid",
                help="Target access point MAC, required for local scans or duplicate names",
            )
            cmd.add_argument(
                "--experimental-c310",
                action="store_true",
                help=f"C310 V1 {C310_BUILD[2]} only. Skip scanning. "
                "A move to a different SSID is unverified.",
            )
            cmd.add_argument("--apply", action="store_true", help="Submit one live network change")
            cmd.add_argument(
                "--wait",
                type=int,
                default=90,
                metavar="SECONDS",
                help="Time to wait for read-back after a join (default 90)",
            )
    return root


def validate(args):
    if not 0 < args.port < 65536:
        raise Problem("Port must be between 1 and 65535.")
    if args.expect_mac is not None:
        args.expect_mac = mac(args.expect_mac)
    if args.command != "switch":
        return
    validate_ssid(args.ssid)
    if args.experimental_c310 and (args.interface is not None or args.bssid is not None):
        raise Problem("--experimental-c310 cannot be combined with --interface or --bssid.")
    if args.bssid is not None:
        args.bssid = mac(args.bssid)
    if not 1 <= args.wait <= 600:
        raise Problem("--wait must be between 1 and 600 seconds.")


def secret(label: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(f"{label} (hidden) ")
        except (getpass.GetPassWarning, EOFError, OSError) as exc:
            raise Problem("Cannot prompt securely. Run this in an interactive terminal.") from exc
    if not value:
        raise Problem(f"{label} cannot be empty.")
    return value


def confirm(current: Status):
    print("The camera may go offline and require physical recovery. Keep the old Wi-Fi on.")
    if not sys.stdin.isatty():
        raise Problem("Live changes require interactive confirmation.")
    entered = input(f"Type the camera MAC {current.mac} to switch, or press Enter to cancel  ")
    if entered.strip().upper().replace("-", ":") != current.mac:
        raise Problem("Cancelled. No change sent.")


async def verify(args, password: str, before: Status) -> int:
    """Only re-read status. A dropped HTTP reply is common when the radio switches."""
    deadline = time.monotonic() + args.wait
    last = None
    while time.monotonic() < deadline:
        await asyncio.sleep(min(5, max(0, deadline - time.monotonic())))
        try:
            async with Camera(str(args.host), args.port, password) as camera:
                after = await camera.status()
        except Unavailable:
            continue
        except Problem as exc:
            print(f"Status check stopped. {exc}", file=sys.stderr)
            break
        if after.mac != before.mac or after.model != before.model:
            print("The original IP now belongs to another device.", file=sys.stderr)
            break
        last = after.describe_ssid()
        if after.matches_ssid(args.ssid):
            print(f"Verified {before.mac} on {args.ssid!r} at {args.host}.")
            return 0
    if last is not None:
        print(f"Last reported network {last}.", file=sys.stderr)
    print(
        f"Switch unverified. Check DHCP for {before.mac} and run status before trying again.",
        file=sys.stderr,
    )
    return 4


async def show_scan(camera: Camera, interface: str | None) -> None:
    scan = await camera.scan()
    for ap in scan.networks:
        print(ap.describe())
    encrypt_password(scan.public_key, b"preview-only")
    print("Camera setup key passed an offline encryption check.")
    if not scan.networks and interface:
        networks = local_networks(interface)
        for ap in networks:
            print(ap.describe())
        if not networks:
            print("The adapter found no compatible 2.4 GHz WPA2 networks.")
    elif not scan.networks:
        print("No networks returned. On Linux, try --interface with a Wi-Fi adapter.")


async def execute(args) -> int:
    validate(args)
    password = secret("Camera admin password")
    async with Camera(str(args.host), args.port, password) as camera:
        current = await camera.status()
        if args.expect_mac and args.expect_mac != current.mac:
            raise Problem("Camera MAC mismatch. Check the address.")
        print(current.describe())
        if args.command == "status":
            return 0
        build = (current.model, current.hardware, current.firmware)
        if args.command == "scan":
            if build == C310_BUILD:
                print("This C310 build rejects scans. See switch --help for --experimental-c310.")
            await show_scan(camera, args.interface)
            return 0
        if current.matches_ssid(args.ssid):
            print("Already on the requested SSID. No change sent.")
            return 0

        if build in UNSUPPORTED_BUILDS:
            raise Rejected(
                "Wi-Fi switching is unsupported on this build. Both onboarding (-40105) "
                "and the C310 action (-40106) were rejected in testing. No change sent."
            )
        if args.experimental_c310:
            if build != C310_BUILD:
                raise Problem(f"--experimental-c310 requires C310 V1 {C310_BUILD[2]}.")
            print(f"Experimental C310 switch to {args.ssid!r}. Only the existing SSID was tested.")
            print("No scan. Verify 2.4 GHz WPA2 coverage. The camera may save a bad password.")
        else:
            if build == C310_BUILD:
                raise Rejected(
                    "This C310 build rejects scans. Preview with --experimental-c310 first."
                )
            scan = await camera.scan()
            encrypt_password(scan.public_key, b"preview-only")
            target = choose(scan, args.ssid, args.bssid, args.interface)
            print(f"Target {target.describe()}")
            if target.local:
                print("Only the local adapter saw this radio. Camera coverage is unknown.")
        if not args.apply:
            print("Dry run passed. No Wi-Fi password tested or change sent. Use --apply to switch.")
            return 0

        confirm(current)
        wifi = secret("Wi-Fi password").encode()
        if args.experimental_c310:
            validate_passphrase(wifi)
        else:
            # Pin the previewed radio, even when it was the only match before confirmation.
            fresh = await camera.scan()
            checked = choose(fresh, args.ssid, target.bssid, args.interface)
            if checked.local != target.local:
                raise Problem("Scan source changed. Preview the switch again.")
            payload = join_payload(checked, fresh.public_key, wifi)
        if await camera.status() != current:
            raise Problem("Camera identity or network changed during confirmation.")
        print("Submitting one Wi-Fi change...", flush=True)
        try:
            if args.experimental_c310:
                await camera.join_c310(args.ssid, wifi)
            else:
                await camera.join(payload)
        except Unavailable:
            print("No reliable reply. Checking the camera without resending.")
        else:
            print("Camera acknowledged the request. Checking the new connection.")
    return await verify(args, password, current)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        # Keep Ctrl-C immediate during blocking prompts and camera calls.
        # asyncio.run() can defer cancellation until after the join.
        with asyncio.Runner() as runner:
            return runner.get_loop().run_until_complete(execute(args))
    except (KeyboardInterrupt, EOFError):
        print("Interrupted. Check status before retrying a live switch.", file=sys.stderr)
        return 130
    except Problem as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3 if isinstance(exc, Rejected) else 2
    except Exception:
        # Never dump a dependency exception that may contain credentials or a session URL.
        print("Unexpected failure. Check the camera with status before retrying.", file=sys.stderr)
        return 1
