# Roadmap

Nothing below is a promise or a date.

## Next (verification, highest priority)
- Run on real hardware: a real LAN, a real desktop (X11 and Wayland/XWayland), and a real nftables, including recovery after a deliberately blocked test port.
- Replace the illustrated mockups with real screenshots once the GUI has been rendered.
- Copy the CI template to `.github/workflows/` and run it on 3.9-3.12.
- Publish a first release (the `netscope.pyz` built by `scripts/build_zipapp.py`).

## Possible
- Verified support links (see `docs/SUPPORT_LINKS.md`).
- Packaging: `.deb`/AUR/Flatpak/PyPI once releases exist.
- Larger, verified OUI vendor list.
- IPv6 neighbour discovery view; per-address (not only per-port) inbound blocks.
- More alert channels that stay local (e.g. a user-defined command).

## Deliberately out of scope
- Packet capture / deep inspection (use ntopng, Wireshark).
- Telemetry, accounts or cloud features.
- Router/LAN-wide firewalling or outbound per-application filtering (see OpenSnitch).
