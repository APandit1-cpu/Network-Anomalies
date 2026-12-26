# Volunteer sharing: consent and privacy rules (draft)

Status: draft. The server code exists but is not deployed. Nothing has been uploaded.

## What a volunteer shares
Per five-minute window: new socket count, upload bytes, download bytes, and the window's position in the session (0, 1, 2 ...). Plus a random contributor ID and the collection method (snapshot or live).

## What is never shared
IP addresses, peer IDs, device names, exact timestamps, scores, review decisions, the raw CSVs, or anything from the encryption store's key.

## Rules
1. Sharing is off by default. Nothing leaves the Mac without a separate action by the volunteer.
2. The volunteer sees the exact file before sending it.
3. Volunteers monitor only a computer they own or are allowed to monitor.
4. Adults only, unless a parent or guardian consents.
5. A volunteer can delete their contribution using a secret deletion code.
6. Region is optional, typed by the volunteer, no finer than state or province, and never looked up from their IP. It is published only for groups of at least 10 contributors.
7. Server logs do not keep IP addresses longer than the host requires.
8. Traffic totals can still reveal habits, such as when someone was streaming. The consent text says so.

## Access and retention
Only the owner can read submissions, using a secret token. Volunteers may see group summaries later (not built). Submissions are deleted after 180 days.

## Open decisions
- Who is responsible for the data and how volunteers contact them.

## Try it locally
```sh
OWNER_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))') python3 share_server.py
# in a second terminal
.venv/bin/python share_export.py
python3 share_send.py http://127.0.0.1:8766
```

## Deploying
Run it as a Render web service, separate from the static site. Start command `python3 share_server.py`, with `HOST=0.0.0.0`, a secret `OWNER_TOKEN`, and `DATA_DIR` on persistent storage. Without persistent storage, submissions are lost on restart or redeploy.
