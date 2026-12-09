"""Build a deployment release package for CLOUD-01."""
from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import time
from pathlib import Path

DEV = Path(__file__).resolve().parents[2]
DEFAULT_VERSION = 'cloud01-b2-r1'
DEFAULT_DIST = 'b2-r1'
FILES = [
    ('src/pcloud', 'src/pcloud'),
    ('migrations', 'migrations'),
    ('deploy/cloud01', 'deploy/cloud01'),
    ('pyproject.toml', 'pyproject.toml'),
    ('requirements.lock', 'requirements.lock'),
    ('README.md', 'README.md'),
]


def collect() -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    for source, _ in FILES:
        path = DEV / source
        if path.is_file():
            items.append((source, path))
        elif path.is_dir():
            for child in sorted(path.rglob('*')):
                if child.is_file() and '__pycache__' not in child.parts and child.suffix != '.pyc':
                    items.append((child.relative_to(DEV).as_posix(), child))
    return items


def main() -> int:
    parser = argparse.ArgumentParser(description='Build CLOUD-01 release tarball.')
    parser.add_argument('--version', default=DEFAULT_VERSION)
    parser.add_argument('--dist-name', default=DEFAULT_DIST)
    args = parser.parse_args()
    version = args.version
    out = DEV / '.local' / 'cloud01-dist' / args.dist_name
    out.mkdir(parents=True, exist_ok=True)
    package_root = out / f'pcloud-{version}'
    if package_root.exists():
        import shutil
        shutil.rmtree(package_root)
    files = collect()
    manifest = {'format': 1, 'version': version, 'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                'files': []}
    total = 0
    for relative, source in files:
        data = source.read_bytes()
        target = package_root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        manifest['files'].append({'path': relative, 'size': len(data), 'sha256': digest})
        total += len(data)
    manifest['file_count'] = len(files)
    manifest['payload_bytes'] = total
    (package_root / 'MANIFEST.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2), 'utf-8')
    archive = out / f'pcloud-{version}.tar.gz'

    def _normalize_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
        if info.isdir():
            info.mode = 0o755
        elif info.name.endswith('.sh'):
            info.mode = 0o755
        else:
            info.mode = 0o644
        return info

    with tarfile.open(archive, 'w:gz') as tar:
        tar.add(package_root, arcname=f'pcloud-{version}', filter=_normalize_tarinfo)
    package_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest_bytes = len((package_root / 'MANIFEST.json').read_bytes())
    summary = {'version': version, 'package': str(archive), 'package_sha256': package_sha,
               'manifest_sha256': hashlib.sha256((package_root / 'MANIFEST.json').read_bytes()).hexdigest(),
               'manifest_files': len(files), 'payload_bytes': total,
               'files_in_archive': len(files) + 1, 'unpacked_bytes': total + manifest_bytes,
               'compressed_bytes': archive.stat().st_size}
    (out / 'release.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), 'utf-8')
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
