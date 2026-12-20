#!/usr/bin/env python3
"""Entry point for Wi-Fi Network Scanner (GUI by default, --cli for terminal)."""

import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))


def _report_crash(exc: BaseException) -> None:
    """Write a crash log next to the executable and show a message box."""
    details = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    log_path = Path(sys.executable).resolve().parent / "WiFiNetworkScanner-error.log"
    try:
        log_path.write_text(details, encoding="utf-8")
    except OSError:
        log_path = Path.home() / "Desktop" / "WiFiNetworkScanner-error.log"
        try:
            log_path.write_text(details, encoding="utf-8")
        except OSError:
            pass
    if sys.platform.startswith("win"):
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(
                None,
                "Wi-Fi Network Scanner could not start.\n\n"
                f"Error details were saved to:\n{log_path}\n\n"
                "Please send that file to the developer.",
                "Wi-Fi Network Scanner",
                0x10,
            )
        except Exception:
            pass
    else:
        print(details, file=sys.stderr)


if __name__ == "__main__":
    try:
        from wifi_scanner.app import main

        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001 - last-resort crash reporter
        _report_crash(exc)
        raise SystemExit(1)
