#!/bin/sh
# NetScope user-level installer. No sudo, nothing outside your home directory.
#   ./install.sh               install
#   ./install.sh --uninstall   remove what this script installed (your data is kept)
# Installs:  $PREFIX/lib/netscope/netscope.pyz   and   $PREFIX/bin/netscope
# PREFIX defaults to $HOME/.local (override with NETSCOPE_PREFIX=/some/dir).
# It does NOT install the .desktop file or the systemd unit (see README), and never
# touches ~/.local/share/netscope or ~/.local/state/netscope (use `netscope purge`).
set -eu

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" = "0" ] && [ "${NETSCOPE_ALLOW_ROOT:-}" != "1" ]; then
    die "do not run this as root: it installs for the current user only (no sudo needed). (Containers/tests: NETSCOPE_ALLOW_ROOT=1 installs into root's HOME.)"
fi
[ -n "${HOME:-}" ] || die "HOME is not set."

PREFIX="${NETSCOPE_PREFIX:-$HOME/.local}"
LIBDIR="$PREFIX/lib/netscope"
BINDIR="$PREFIX/bin"
PYZ="$LIBDIR/netscope.pyz"
LAUNCHER="$BINDIR/netscope"
MARK="# netscope-installed-by-install.sh"
HERE="$(cd "$(dirname "$0")" && pwd)"

uninstall() {
    say "Uninstalling NetScope from $PREFIX"
    if [ -f "$LAUNCHER" ] && grep -q "$MARK" "$LAUNCHER" 2>/dev/null; then
        say "removing $LAUNCHER"; rm -f "$LAUNCHER"
    elif [ -e "$LAUNCHER" ]; then
        say "leaving $LAUNCHER: it was not created by this installer"
    else
        say "no launcher at $LAUNCHER (nothing to do)"
    fi
    if [ -f "$PYZ" ]; then say "removing $PYZ"; rm -f "$PYZ"; else say "no $PYZ (nothing to do)"; fi
    if [ -d "$LIBDIR" ]; then rmdir "$LIBDIR" 2>/dev/null && say "removed empty $LIBDIR" || true; fi
    say "Your data (~/.local/share/netscope, ~/.local/state/netscope) was NOT touched."
    say "To delete it too, run 'netscope purge' BEFORE uninstalling."
    say "Done."
}

case "${1:-}" in
    --uninstall) uninstall; exit 0 ;;
    "") ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) die "unknown option: $1 (use --uninstall or no argument)" ;;
esac

say "Checking for python3 >= 3.9"
command -v python3 >/dev/null 2>&1 || die "python3 not found. Install it with your package manager."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || die "Python 3.9 or newer is required."
[ -f "$HERE/scripts/build_zipapp.py" ] || die "run this script from a NetScope checkout."

say "Creating $LIBDIR"
mkdir -p "$LIBDIR"
say "Building $PYZ (python3 scripts/build_zipapp.py)"
python3 "$HERE/scripts/build_zipapp.py" --output "$PYZ"
say "Creating $BINDIR"
mkdir -p "$BINDIR"
if [ -e "$LAUNCHER" ] && ! grep -q "$MARK" "$LAUNCHER" 2>/dev/null; then
    die "$LAUNCHER already exists and was not created by this installer; not overwriting."
fi
say "Writing launcher $LAUNCHER"
printf '#!/bin/sh\n%s\nexec python3 "%s" "$@"\n' "$MARK" "$PYZ" > "$LAUNCHER"
chmod 755 "$LAUNCHER"

case ":$PATH:" in
    *":$BINDIR:"*) say "$BINDIR is already in your PATH." ;;
    *) say "NOTE: $BINDIR is not in your PATH. Add it, e.g.: export PATH=\"$BINDIR:\$PATH\"" ;;
esac
say "Installed. Try:  netscope report"
say "Optional, by hand: packaging/netscope.desktop and docs/netscope-monitor.service (see README)."
say "Uninstall with:  ./install.sh --uninstall"
