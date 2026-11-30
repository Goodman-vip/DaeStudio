"""Fetch pinned official runtime inputs on the build host."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile

root = Path(__file__).resolve().parents[1]
dest = root / 'dist/core'
dest.mkdir(parents=True, exist_ok=True)
for name in ('dae-core.json', 'CORE-NOTICE.txt'):
    shutil.copyfile(root / 'deploy/runtime' / name, dest / name)

def verified(name, url, digest):
    path = dest / name
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        subprocess.run(['curl', '-fLsS', '--retry', '3', '--max-time', '180', url, '-o', str(path)], check=True)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f'Checksum mismatch: {name}')
    return path

for arch, label in [('arm64','arm64'), ('amd64','x86_64')]:
    name = f'dae-linux-{label}.zip'
    asset = json.loads((dest/'dae-core.json').read_text())['assets'][name]
    with zipfile.ZipFile(verified(name, asset['url'], asset['sha256'])) as archive:
        (dest/f'dae-linux-{arch}').write_bytes(archive.read(f'dae-linux-{label}'))
        for geo in ('geosite.dat','geoip.dat'):
            (dest/geo).write_bytes(archive.read(geo))
src = verified('dae-source.tar.gz','https://codeload.github.com/daeuniverse/dae/tar.gz/refs/tags/v2.1.3','fb6fb20589dff330f9e2c9cecb07598727d1469d5a85c83758d43f98dabfcdda')
with tarfile.open(src) as archive:
    (dest/'DAE-LICENSE').write_bytes(archive.extractfile('dae-2.1.3/LICENSE').read())
