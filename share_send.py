"""Send a reviewed share-preview.json after the volunteer confirms. Or delete it again."""
import argparse
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

FOLDER = Path(__file__).parent / "local-captures"


def post(url, body):
    request = Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urlopen(request, timeout=60) as response:
        return json.load(response)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("server", help="for example https://your-service.onrender.com")
    p.add_argument("--region", default="", help="optional state or province")
    p.add_argument("--delete", metavar="CODE", help="delete an earlier submission")
    args = p.parse_args()
    url = urlsplit(args.server)
    if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost"):
        p.error("Use an https address")
    base = args.server.rstrip("/")
    if args.delete:
        print(post(base + "/delete", {"code": args.delete}))
        return
    data = json.loads((FOLDER / "share-preview.json").read_text())
    print(json.dumps(data, indent=2))
    print(f"\nRegion: {args.region or '(none)'}\nRead SHARING.md first. Traffic totals can reveal habits.")
    if input("I consent, and I am an adult or have a parent's consent. Type yes to send: ") != "yes":
        print("Nothing sent.")
        return
    code = post(base + "/contribute", {"consent": True, "adult_or_guardian": True,
                                       "region": args.region, "data": data})["deletion_code"]
    record = FOLDER / "deletion-codes.txt"
    with record.open("a") as output:
        os.chmod(record, 0o600)
        output.write(code + "\n")
    print(f"Sent. Deletion code saved in {record}")


if __name__ == "__main__":
    main()
