# Cloudflare Pages deployment

Existing frontend runs unchanged. The Pages Function uses the NOTEPAD_DB D1 binding and same-origin API; NOTEPAD_HOST must be the intended exact hostname. Use a Node-compatible date no earlier than 2026-08-04. The API rejects traffic on other hostnames, including a pages.dev alias when bound to a production host.


## Hosted addresses

Use `https://software.pcb-studios.com/notepad/` as a convenient browser entry point. It redirects to `https://notepad.pcb-studios.com/`, which remains the canonical application origin and API base. Preserve the existing `NOTEPAD_HOST=notepad.pcb-studios.com`, `NOTEPAD_DB` binding, cookie behavior, and access controls. Do not mount the authenticated application at the software site's shared origin: sibling software pages would otherwise share the browser security boundary with private notes and the admin API.

## Testing and migration guidance

Test locally: npm --prefix cloudflare/tests ci; npm --prefix cloudflare/tests test. Python's baseline unit tests can still run on the original app.

Deploy and test an isolated preview with synthetic records and no production bindings. Confirm actual edge password verification and access-control behavior before using live data. Check the current domain, live service revision, outer access policy, account limits, and backup capacity. Keep the original hostname and equivalent access controls; open channels are readable to visitors permitted by that outer boundary. Keep previews isolated from live D1. Do not log bodies, credentials, cookies, or note contents.

For an approved cutover, take a consistent SQLite backup, then temporarily freeze writes for the final export. Run cloudflare/export_legacy.py against the backup, not a copied WAL file. The private export contains plain-text notes and password hashes. Keep it off GitHub and public Pages assets. Apply migrations/0001_notepad.sql to an empty production D1 database, then import that export. Verify row counts, exact note contents by private digest comparison, cookie compatibility, and access protections at the same hostname. Existing sessions are transient and sign-ins may need refreshing, but the original owner cookie works on the original hostname. Verify rollback before switching: restore original routing without discarding any edits accepted on the new endpoint. Keep the old service and backup until acceptance.
