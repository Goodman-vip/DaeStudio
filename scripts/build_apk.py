"""Build and install-test unsigned OpenWrt APKv3 packages using apk-tools 3."""
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

dist = Path("dist").resolve()
version = os.environ["DAED_NEXT_VERSION"]
events = {"post-install": "postinst", "post-upgrade": "postinst",
          "pre-deinstall": "prerm", "post-deinstall": "postrm"}


def package(root, name, arch, executable, scripts=None):
    out = dist / f"{name}-{version}-r1.{arch}.apk"
    cmd = ["apk", "mkpkg", "--files", str(root), "--output", str(out)]
    for field in [f"name:{name}", f"version:{version}-r1", f"arch:{arch}",
                  "license:MIT" if scripts else "license:AGPL-3.0-only",
                  f"description:DaeStudio {name}"]:
        cmd.extend(["--info", field])
    if scripts:
        for event, script in events.items():
            cmd.extend(["--script", f"{event}:{scripts / script}"])
    subprocess.run(cmd, check=True)
    with tempfile.TemporaryDirectory() as target:
        subprocess.run(["apk", "--root", target, "--arch", arch, "--initdb",
                        "--no-network", "--no-scripts", "--allow-untrusted",
                        "add", str(out)], check=True)
        assert os.access(Path(target) / "usr/bin" / executable, os.X_OK)


for arch in ["x86_64", "aarch64_generic", "aarch64_cortex-a53", "aarch64_cortex-a72"]:
    label = "arm64" if arch.startswith("aarch64") else "x86_64"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with tarfile.open(dist / f"luci-app-daed-next_{version}_{label}.ipk") as pkg:
            for kind in ["control", "data"]:
                with tarfile.open(fileobj=io.BytesIO(pkg.extractfile(f"./{kind}.tar.gz").read())) as parts:
                    parts.extractall(root / kind, filter="data")
        package(root / "data", "luci-app-daed-next", arch, "daed-next", root / "control")

        runtime = root / "runtime"
        source = dist / "core"
        binary = runtime / "usr/bin/dae"
        binary.parent.mkdir(parents=True)
        shutil.copyfile(source / ("dae-linux-arm64" if label == "arm64" else "dae-linux-amd64"), binary)
        binary.chmod(0o755)
        for directory, files in [("dae", ["geoip.dat", "geosite.dat"]),
                                 ("doc/dae", ["DAE-LICENSE", "CORE-NOTICE.txt", "dae-source.tar.gz"])]:
            dest = runtime / "usr/share" / directory
            dest.mkdir(parents=True)
            for filename in files:
                shutil.copyfile(source / filename, dest / filename)
        package(runtime, "daestudio-runtime", arch, "dae")
