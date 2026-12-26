"""Write the file a volunteer would share, for review. This does not upload anything."""
import argparse
import json
from pathlib import Path
import secrets

from import_captures import IMPORT_ROOT
from private_store import Store


def export(rows, method):
    """Keep only the fields listed in SHARING.md."""
    return {"version": 1, "contributor": secrets.token_hex(8), "method": method,
            "windows": [{"index": i, "new_sockets": r["values"][0], "upload_bytes": r["values"][1],
                         "download_bytes": r["values"][2]} for i, r in enumerate(rows)]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--store", type=Path, default=IMPORT_ROOT)
    p.add_argument("--method", choices=["snapshot", "live"], default="snapshot")
    p.add_argument("--output", type=Path, default=Path(__file__).parent / "local-captures/share-preview.json")
    args = p.parse_args()
    rows = Store(args.store).rows()
    if not rows:
        p.error("No windows to export")
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    args.output.write_text(json.dumps(export(rows, args.method), indent=2) + "\n")
    args.output.chmod(0o600)
    print(f"Wrote {len(rows)} windows to {args.output}. Nothing was uploaded.")


if __name__ == "__main__":
    main()
