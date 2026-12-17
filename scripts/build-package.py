#!/usr/bin/env python3
"""
Cross-platform packager for SSH Agent Guard (Slackware/Unraid 4-part .txz + .plg SHA256 updater).

Packages `src/` into `archive/ssh-agent-guard-<version>-noarch-<build>.txz` with:
- Normalized LF line endings on text files
- root:root ownership (uid=0, gid=0)
- 0755 permissions on directories and bin/*.php, 0644 on other files
- Automatic SHA256 update in ssh-agent-guard.plg
"""

import argparse
import hashlib
import io
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
PLG_FILE = ROOT / "ssh-agent-guard.plg"
ARCHIVE_DIR = ROOT / "archive"

TEXT_EXTENSIONS = {
    ".php", ".page", ".js", ".css", ".json", ".md", ".txt", ".sh", ".plg", ".yml", ".yaml"
}


def get_metadata() -> tuple[str, str]:
    plg_text = PLG_FILE.read_text(encoding="utf-8")
    m_ver = re.search(r'<!ENTITY\s+version\s+"([^"]+)"', plg_text)
    if not m_ver:
        raise RuntimeError("Could not find <!ENTITY version ...> in ssh-agent-guard.plg")
    m_bld = re.search(r'<!ENTITY\s+pkgBuild\s+"([^"]+)"', plg_text)
    pkg_build = m_bld.group(1) if m_bld else "1"
    return m_ver.group(1), pkg_build


def build_txz(version: str, pkg_build: str) -> Path:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    out_path = ARCHIVE_DIR / f"ssh-agent-guard-{version}-noarch-{pkg_build}.txz"

    entries = sorted(SRC_DIR.rglob("*"))
    with tarfile.open(out_path, "w:xz", format=tarfile.USTAR_FORMAT) as tf:
        for path in entries:
            rel = path.relative_to(SRC_DIR).as_posix()
            info = tarfile.TarInfo(name=rel)
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mtime = 1700000000

            if path.is_dir():
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            else:
                data = path.read_bytes()
                if path.suffix.lower() in TEXT_EXTENSIONS:
                    data = data.replace(b"\r\n", b"\n")
                info.type = tarfile.REGTYPE
                info.size = len(data)
                is_bin = "/bin/" in f"/{rel}" and path.suffix == ".php"
                info.mode = 0o755 if is_bin else 0o644
                tf.addfile(info, io.BytesIO(data))

    return out_path


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def update_plg_sha256(sha256: str) -> None:
    plg_text = PLG_FILE.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'(<!ENTITY\s+sha256\s+")([^"]+)(")',
        rf'\g<1>{sha256}\g<3>',
        plg_text,
        count=1,
    )
    if count != 1:
        raise RuntimeError("Could not update <!ENTITY sha256 ...> in ssh-agent-guard.plg")
    PLG_FILE.write_bytes(updated.replace("\r\n", "\n").encode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Unraid .txz package for SSH Agent Guard")
    parser.add_argument("--verify", action="store_true", help="Verify existing .txz matches .plg SHA256")
    args = parser.parse_args()

    version, pkg_build = get_metadata()
    if args.verify:
        txz_path = ARCHIVE_DIR / f"ssh-agent-guard-{version}-noarch-{pkg_build}.txz"
        if not txz_path.is_file():
            raise SystemExit(f"Missing archive: {txz_path}")
        actual = compute_sha256(txz_path)
        plg_text = PLG_FILE.read_text(encoding="utf-8")
        m = re.search(r'<!ENTITY\s+sha256\s+"([^"]+)"', plg_text)
        expected = m.group(1) if m else ""
        if actual != expected:
            raise SystemExit(f"SHA256 mismatch: archive={actual}, plg={expected}")
        print(f"Verified {txz_path.name} SHA256={actual}")
        return

    txz_path = build_txz(version, pkg_build)
    sha = compute_sha256(txz_path)
    update_plg_sha256(sha)
    print(f"Built {txz_path} ({txz_path.stat().st_size} bytes)")
    print(f"Updated ssh-agent-guard.plg SHA256={sha}")


if __name__ == "__main__":
    main()
