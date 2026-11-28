#!/usr/bin/env python3
"""Build a self-contained installer using a previously verified core cache."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile
import build_packages as packages

parser = argparse.ArgumentParser()
parser.add_argument('--core-dir', required=True, type=Path)
parser.add_argument('--panel', required=True, type=Path)
parser.add_argument('--arch', choices=['arm64', 'amd64', '386'], required=True)
parser.add_argument('--output', required=True, type=Path)
args = parser.parse_args()
core = args.core_dir
label = {'arm64': 'arm64', 'amd64': 'x86_64', '386': 'x86_32'}[args.arch]
archive = 'dae-linux-' + label + '.zip'
metadata = json.loads((core / 'dae-core.json').read_text())
assert hashlib.sha256((core / archive).read_bytes()).hexdigest() == metadata['assets'][archive]['sha256'], 'Core archive checksum mismatch'
binary = (core / ('dae-linux-' + args.arch)).read_bytes()
with zipfile.ZipFile(core / archive) as z:
    assert any(z.read(n) == binary for n in z.namelist() if Path(n).name in ('dae', archive[:-4])), 'Core differs from verified archive'
root = Path(__file__).resolve().parent.parent
files = {name: ((root / name).read_bytes(), 0o644) for name in ['LICENSE']}
for name in ['install.sh', 'uninstall.sh']:
    files[name] = ((root / 'scripts' / name).read_bytes(), 0o755)
files['daed-next-linux-' + args.arch] = (args.panel.read_bytes(), 0o755)
files['runtime/dae-linux-' + args.arch] = (binary, 0o755)
for name in ['geoip.dat', 'geosite.dat', 'DAE-LICENSE', 'CORE-NOTICE.txt', 'dae-core.json', 'dae-source.tar.gz']:
    files['runtime/' + name] = ((core / name).read_bytes(), 0o644)
sums = ''.join(hashlib.sha256(data).hexdigest() + '  ' + name.removeprefix('runtime/') + '\n' for name, (data, _) in files.items() if name.startswith('runtime/'))
files['runtime/SHA256SUMS'] = (sums.encode(), 0o644)
args.output.parent.mkdir(parents=True, exist_ok=True)
tar = args.output.with_suffix('.tar.gz')
packages._bundle_tar_gz(str(tar), files)
packages.build_self_extracting_run(str(args.output), str(tar), label)
print(args.output)
