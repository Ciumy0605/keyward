"""Confronta il sito on-prem in esecuzione con frontend/staticwebapp.config.json.

    python check-headers.py https://keyward.example.org
    python check-headers.py https://localhost:8443 --insecure   # certificato self-signed

Controlla: globalHeaders su pagina, asset e rotta SPA; Cache-Control di
/assets/*; fallback SPA verso index.html; 404 (non index.html) per i percorsi
esclusi; MIME del manifest; /api/health dal backend. Esce con 1 se qualcosa
non torna.
"""
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

SWA = json.loads(
    (Path(__file__).resolve().parents[2] / "frontend" / "staticwebapp.config.json").read_text("utf-8")
)


def fetch(base: str, path: str, ctx) -> tuple[int, dict, bytes]:
    try:
        with urllib.request.urlopen(base + path, context=ctx, timeout=10) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def main() -> int:
    base = sys.argv[1].rstrip("/")
    ctx = ssl._create_unverified_context() if "--insecure" in sys.argv else None
    errors: list[str] = []

    def expect(cond: bool, msg: str) -> None:
        print(("ok   " if cond else "FAIL ") + msg)
        if not cond:
            errors.append(msg)

    status, h, index = fetch(base, "/", ctx)
    expect(status == 200, f"/ -> 200 (got {status})")
    asset = re.search(rb'/assets/[^"]+\.js', index)
    expect(asset is not None, "index.html references an /assets/*.js bundle")

    pages = {"/": h, "/vault/qualcosa": fetch(base, "/vault/qualcosa", ctx)[1]}
    if asset:
        a_status, a_h, _ = fetch(base, asset.group().decode(), ctx)
        expect(a_status == 200, f"{asset.group().decode()} -> 200")
        expect(
            a_h.get("cache-control") == SWA["routes"][0]["headers"]["Cache-Control"],
            "/assets/* Cache-Control matches routes[0]",
        )
        pages["/assets/*"] = a_h
    for path, hdrs in pages.items():
        for name, value in SWA["globalHeaders"].items():
            expect(hdrs.get(name.lower()) == value, f"{path}: {name}")

    s, _, body = fetch(base, "/vault/qualcosa", ctx)
    expect(s == 200 and body == index, "SPA route falls back to index.html")
    for path in SWA["navigationFallback"]["exclude"]:
        probe = path.replace("*", "non-esiste.js") if "*" in path else path
        s, _, body = fetch(base, probe, ctx)
        if "*" in path:
            expect(s == 404, f"{probe} -> 404, not the SPA (got {s})")
        else:
            expect(s == 200 and body != index, f"{probe} served as a file")

    for ext, mime in SWA.get("mimeTypes", {}).items():
        s, mh, _ = fetch(base, "/manifest" + ext, ctx)
        expect(mh.get("content-type", "").startswith(mime), f"*{ext} Content-Type {mime}")

    s, _, body = fetch(base, "/api/health", ctx)
    expect(s == 200 and json.loads(body).get("status") == "ok", "/api/health -> ok")

    print(f"\n{len(errors)} problemi" if errors else "\ntutto allineato")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
