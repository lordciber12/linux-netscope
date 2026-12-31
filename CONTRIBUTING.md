# Contributing / Contribuir

Thanks for helping. Gracias por ayudar.

## Ground rules
- **Python 3.9+, standard library only.** No runtime dependencies (`dependencies = []`). A test (`tests/test_no_telemetry.py`) rejects network-client imports and non-stdlib imports in `src/netscope`.
- **No telemetry**, ever. Nothing may leave the machine except the probes the user configures.
- Firewall code must stay inside the dedicated `inet netscope` table and keep the allow-list validator strict; never add an override for the admin-lockout refusals.
- Every user-visible string exists in **both** Spanish and English (`src/netscope/i18n.py`; parity is tested).
- Be honest in docs: say what was and was not verified.

## Run the tests
```
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v
```
Tests use fake `/proc`, a fake nft backend and a fake tkinter; they need no root, network, display or nftables. Skipped tests (e.g. `nft -c` when `nft` is absent) are normal.

## Regenerating assets
`python3 scripts/make_assets.py` rewrites `assets/` and `docs/images/`; `--check` fails if they are out of date. The mockups are illustrations, not screenshots. If you have a real display, real screenshots are very welcome (put them under `docs/images/screenshots/` and say what system they came from).

## Building
`python3 scripts/build_zipapp.py` -> `dist/netscope.pyz` (not committed).

## Pull requests
Keep them focused; include the exact test command and result; state what you could **not** verify (real networks, real nftables, real desktop are the big ones). Reports from real systems are the most valuable contribution right now.

## Workflows
`.github/` is not edited by the automation that produced the repository; the CI template is in `ci/github-workflows/tests.yml` and must be copied by hand.

License: contributions are under the MIT License.
