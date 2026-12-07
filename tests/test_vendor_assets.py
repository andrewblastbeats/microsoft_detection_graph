import hashlib
import json
from pathlib import Path


def test_vendored_assets_match_manifest_and_ship_licenses():
    static_dir = Path("src/detection_graph/static")
    manifest = json.loads((static_dir / "vendor-manifest.json").read_text(encoding="utf-8"))

    for artifact in manifest["artifacts"]:
        asset = Path(artifact["filename"])
        license_file = Path(artifact["license_file"])

        assert asset.is_file()
        assert hashlib.sha256(asset.read_bytes()).hexdigest() == artifact["sha256"]
        assert license_file.is_file()
        assert artifact["license"] == "MIT"
