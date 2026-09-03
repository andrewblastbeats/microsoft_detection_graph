"""Helper script to vendor Graphology and Sigma UMD builds.

Downloads specified versions, computes SHA256 checksums, and writes a
manifest to `src/detection_graph/static/vendor-manifest.json`.

Usage:
  python dev_scripts/vendor_sigma.py

Edit the URLS/versions below to change which packages to vendor.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import urllib.request

ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "src" / "detection_graph" / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)

ARTIFACTS = [
    {
        "name": "graphology",
        "version": "0.21.1",
        "url": "https://unpkg.com/graphology@0.21.1/dist/graphology.umd.min.js",
        "filename": "graphology.umd.min.js",
    },
    {
        "name": "sigma",
        "version": "2.3.0",
        "url": "https://unpkg.com/sigma@2.3.0/build/sigma.umd.min.js",
        "filename": "sigma.umd.min.js",
    },
]


def sha256_bytes(b: bytes) -> str:
    h = hashlib.sha256()
    h.update(b)
    return h.hexdigest()


def download(url: str) -> bytes:
    print(f"Downloading {url}")
    with urllib.request.urlopen(url, timeout=60) as resp:
        return resp.read()


def main() -> int:
    manifest = {"artifacts": []}

    for a in ARTIFACTS:
        # Some packages expose different paths on CDNs; try common candidates
        candidates = [a["url"]]
        if a["name"] == "sigma":
            candidates.extend([
                f"https://unpkg.com/sigma@{a['version']}/build/sigma.umd.min.js",
                f"https://unpkg.com/sigma@{a['version']}/dist/sigma.min.js",
                f"https://cdn.jsdelivr.net/npm/sigma@{a['version']}/dist/sigma.min.js",
                f"https://cdn.jsdelivr.net/npm/sigma@{a['version']}/build/sigma.umd.min.js",
                f"https://unpkg.com/sigma@{a['version']}/browser/sigma.umd.min.js",
            ])

        data = None
        last_err = None
        for url in candidates:
            try:
                data = download(url)
                # if successful, remember the resolved url
                a["url"] = url
                break
            except Exception as e:
                last_err = e
        if data is None:
            print(f"Failed to download {a['name']} from candidates: {last_err}")
            return 2

        sha = sha256_bytes(data)
        outpath = STATIC_DIR / a["filename"]
        outpath.write_bytes(data)
        print(f"Wrote {outpath} ({len(data)} bytes, sha256={sha})")

        manifest["artifacts"].append(
            {
                "name": a["name"],
                "version": a["version"],
                "url": a["url"],
                "filename": str(outpath.relative_to(ROOT)),
                "sha256": sha,
            }
        )

    manifest_path = STATIC_DIR / "vendor-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"Wrote manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
