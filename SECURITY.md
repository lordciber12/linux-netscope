# Security policy / Política de seguridad

## Supported versions
Only the latest commit on the default branch (pre-release 0.1.0; no release published yet).

## Reporting a vulnerability
Please **do not open a public issue** for a security problem. Use GitHub's private vulnerability reporting for this repository (Security tab -> "Report a vulnerability") if it is enabled. If it is not enabled, open a public issue that says only "security contact requested" with **no details**, and the maintainer will arrange a private channel. (No security e-mail address is published because none has been verified.)

Por favor **no abra un issue público** con detalles de una vulnerabilidad: use el reporte privado de GitHub (pestaña Security) si está activado; si no, abra un issue que solo diga «contacto de seguridad solicitado», sin detalles.

## Scope of interest
- The firewall guard: anything that lets it touch rules outside the `inet netscope` table, bypass the lockout refusals, skip the logged history, or leave a block that does not expire.
- Privilege handling (it must never escalate silently or store passwords).
- Path handling in `purge` (it must delete only NetScope's own data directories).
- Parsing of untrusted data (DNS replies, `/proc`, ARP/neighbour output).

## Known limits
See the README "Limitations" section. NetScope has only been tested in a sandbox; the firewall guard has not been applied to a real nftables. Use it on a machine where a mistake is recoverable (console access) until it has had real-world testing.
