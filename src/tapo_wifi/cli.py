"""Command-line entry point. All operations except switch --apply are read only."""

import argparse
import asyncio
import getpass
import ipaddress
import os
import stat
import sys
import time
import warnings
from importlib.metadata import version
from pathlib import Path

from .camera import Camera, Rejected, Status, Unavailable
from .wifi import Problem, choose, join_payload, local_networks, mac, validate_ssid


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
        ("scan", "List access points visible to the camera"),
        ("switch", "Preview a Wi-Fi change, or submit it with --apply"),
    ):
        cmd = commands.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)
        cmd.add_argument("host", metavar="CAMERA_IP", type=ipaddress.IPv4Address)
        cmd.add_argument("--port", type=int, default=443, help="Camera control port (default 443)")
        cmd.add_argument(
            "--camera-password-file",
            type=Path,
            metavar="FILE",
            help="Private file containing the Tapo admin password",
        )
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
            cmd.add_argument("--from-ssid", help="Require this current network before switching")
            cmd.add_argument("--apply", action="store_true", help="Submit one live network change")
            cmd.add_argument(
                "--wifi-password-file",
                type=Path,
                metavar="FILE",
                help="Private file containing the target Wi-Fi password (live only)",
            )
            cmd.add_argument(
                "--yes",
                action="store_true",
                help="Skip confirmation with --apply, --expect-mac, --from-ssid and --bssid",
            )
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
    if args.bssid is not None:
        args.bssid = mac(args.bssid)
    if args.from_ssid is not None:
        validate_ssid(args.from_ssid)
    if args.yes and not (args.apply and args.expect_mac and args.from_ssid and args.bssid):
        raise Problem("--yes requires --apply, --expect-mac, --from-ssid and --bssid.")
    if args.wifi_password_file and not args.apply:
        raise Problem("Dry runs use a dummy password. Omit --wifi-password-file.")
    if not 1 <= args.wait <= 600:
        raise Problem("--wait must be between 1 and 600 seconds.")


def secret(path: Path | None, label: str) -> str:
    if path is not None:
        try:
            with path.open("rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise Problem(f"Use a regular file for the {label}.")
                if os.name == "posix" and info.st_mode & 0o077:
                    raise Problem(f"Restrict the {label} file to its owner (chmod 600).")
                raw = stream.read(4097)
            if len(raw) > 4096:
                raise Problem(f"The {label} file is too large.")
            value = raw.decode().removesuffix("\n").removesuffix("\r")
        except (OSError, UnicodeError) as exc:
            raise Problem(f"Could not read the {label} file as UTF-8.") from exc
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass(f"{label} (hidden) ")
            except (getpass.GetPassWarning, EOFError, OSError) as exc:
                raise Problem(f"Cannot prompt securely. Provide a private {label} file.") from exc
    if not value or any(c in value for c in "\r\n\0"):
        raise Problem(f"Expected one non-empty line for the {label}.")
    return value


def confirm(args, current: Status):
    print("The camera may go offline and require physical recovery. Keep the old Wi-Fi on.")
    if not args.yes:
        if not sys.stdin.isatty():
            raise Problem(
                "Live changes require interactive confirmation or the guarded --yes option."
            )
        entered = input(f"Type the camera MAC {current.mac} to switch, or press Enter to cancel  ")
        if not entered or mac(entered.strip()) != current.mac:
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
        last = after.ssid
        if after.matches_ssid(args.ssid):
            print(f"Verified {before.mac} on {args.ssid!r} at {args.host}.")
            return 0
    if last is not None:
        print(f"Last reported network {last!r}.", file=sys.stderr)
    print(
        f"Switch unverified. Check DHCP for {before.mac} and run status before trying again.",
        file=sys.stderr,
    )
    return 4


async def execute(args) -> int:
    validate(args)
    password = secret(args.camera_password_file, "Camera admin password")
    async with Camera(str(args.host), args.port, password) as camera:
        current = await camera.status()
        if args.expect_mac and args.expect_mac != current.mac:
            raise Problem("Camera MAC mismatch. Check the address.")
        print(current.describe())
        if args.command == "status":
            return 0
        if args.command == "scan":
            networks = (await camera.scan()).networks
            if not networks and args.interface:
                networks = local_networks(args.interface)
            for ap in networks:
                print(ap.describe())
            if not networks:
                print("No networks returned. On Linux, try --interface with a Wi-Fi adapter.")
            return 0

        if current.matches_ssid(args.ssid):
            print("Already on the requested SSID. No change sent.")
            return 0
        if args.from_ssid and not current.matches_ssid(args.from_ssid):
            raise Problem("The camera is not on the expected source network.")

        scan = await camera.scan()
        target = choose(scan, args.ssid, args.bssid, args.interface)
        print(f"Target {target.describe()}")
        if target.local:
            print("Only the local adapter saw this radio. Camera coverage is unknown.")
        # Exercise encryption without requesting the real Wi-Fi password in preview mode.
        join_payload(target, scan.public_key, b"preview-only")
        if not args.apply:
            print("Dry run passed. No Wi-Fi password tested or change sent. Use --apply to switch.")
            return 0

        confirm(args, current)
        wifi = secret(args.wifi_password_file, "Wi-Fi password").encode()
        # Pin the previewed radio, even when it was the only match before confirmation.
        fresh = await camera.scan()
        checked = choose(fresh, args.ssid, target.bssid, args.interface)
        if checked.local != target.local:
            raise Problem("Scan source changed. Preview the switch again.")
        payload = join_payload(checked, fresh.public_key, wifi)
        if await camera.status() != current:
            raise Problem("Camera identity or network changed during confirmation.")
        print("Submitting one Wi-Fi change…", flush=True)
        try:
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
        print(f"Error — {exc}", file=sys.stderr)
        return 3 if isinstance(exc, Rejected) else 2
    except Exception:
        # Never dump a dependency exception that may contain credentials or a session URL.
        print("Unexpected failure. Check the camera with status before retrying.", file=sys.stderr)
        return 1
