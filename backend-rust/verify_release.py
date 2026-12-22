"""Check the three distribution files before producing their SHA-256 manifest."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import zipfile

from verify_distribution_apk import verify as verify_apk


ROOT = Path(__file__).resolve().parents[1]
STANDARD = "com.smartvpn.client"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def signing_certificate(profile):
    pins = ROOT / "frontend/android/app/release-signers.properties"
    matches = re.findall(rf"^{re.escape(profile)}=([a-f0-9]{{64}})$",
                         pins.read_text(encoding="utf-8"), re.MULTILINE)
    require(len(matches) == 1, f"missing or duplicate signing certificate for {profile}")
    return matches[0]


def inspect_archive(archive):
    names = archive.namelist()
    require(len(names) == len(set(names)), "duplicate entries in package")
    for name in names:
        part = PurePosixPath(name.replace("\\", "/").lower())
        require(not part.is_absolute() and ".." not in part.parts, "invalid archive path")
        require(not any(item in part.parts for item in ("smartvpn-data", "rust_host_state.json",
                                                        "adaptive-history.json", "key.properties")),
                "application data in package")
        require(part.suffix not in (".db", ".db-wal", ".db-shm", ".svpn", ".keystore", ".jks",
                                    ".pfx", ".p12"), "private data in package")
    require(archive.testzip() is None, "corrupt archive")


def required_endpoints(archive, members):
    for member in members:
        binary = archive.read(member)
        for endpoint in (
            b"backup/export", b"backup/preview", b"backup/restore",
            b"tasks", b"tasks/cancel", b"tuning", b"diagnostics/transfer",
            b"diagnostics/replay", b"traffic/storage", b"traffic/usage",
            b"nodes/chain/stage", b"nodes/chain/probe",
        ):
            require(b"/api/" + endpoint in binary, f"{endpoint!r} missing from {member}")


def android_metadata(apk, tools, signer):
    def invoke(exe, *args):
        return subprocess.check_output([str(tools / exe), *args], encoding="utf-8", errors="replace")

    signature = invoke("apksigner.bat" if os.name == "nt" else "apksigner",
                       "verify", "--print-certs", str(apk))
    certs = re.findall(r"Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]+)", signature)
    require([s.lower() for s in certs] == [signer], f"signing mismatch: {apk.name}")
    badge = invoke("aapt.exe" if os.name == "nt" else "aapt", "dump", "badging", str(apk))
    info = re.search(r"package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", badge)
    require(info, f"no package metadata: {apk.name}")
    return info[1], int(info[2]), info[3]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-tools", type=Path, required=True,
                        help="Android SDK build-tools directory containing apksigner and aapt")
    parser.add_argument("--previous-apk", type=Path, help="previous same-signer standard release")
    parser.add_argument("--signing-profile", choices=("dev50", "dev51"), default="dev50",
                        help="required Android signing certificate for both application IDs")
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    pubspec = (ROOT / "frontend/pubspec.yaml").read_text(encoding="utf-8")
    version, count = re.search(r"(?m)^version:\s*([\w.-]+)\+(\d+)", pubspec).groups()
    require((ROOT / "smartvpn-rust/WINDOWS_VERSION").read_text().strip() == version,
            "Windows version must match pubspec.yaml")
    signer = signing_certificate(args.signing_profile)
    base = "SmartVPN-" + version + "-"
    marker = "-signer-dev50" if args.signing_profile == "dev50" else ""
    files = [args.dist / (base + suffix) for suffix in (
        "windows-x64.zip", f"android-arm64{marker}.apk", f"android-arm64-parallel{marker}.apk")]
    if args.previous_apk:
        old, code, _ = android_metadata(args.previous_apk, args.build_tools, signer)
        require(old == STANDARD and int(count) > code, "not an Android upgrade")
    with zipfile.ZipFile(files[0]) as win:
        inspect_archive(win)
        require("portable.txt" in win.namelist(), "Windows package is not portable")
        require(f"{version}+{count}".encode("utf-16le") in win.read("smartvpn_windows.exe"),
                "Windows runner version mismatch")
        require(version.encode() in win.read("smartvpn-service-current.exe"),
                "Windows backend version mismatch")
        required_endpoints(win, ("data/app.so", "smartvpn-service-current.exe"))
    for apk, package in zip(files[1:], (STANDARD, STANDARD + ".parallel")):
        require(android_metadata(apk, args.build_tools, signer) == (package, int(count), version),
                f"incorrect application ID or version: {apk.name}")
        verify_apk(apk, "Rust", ["arm64-v8a"])
        subprocess.run([str(args.build_tools / ("zipalign.exe" if os.name == "nt" else "zipalign")),
                        "-c", "-P", "16", "4", str(apk)], check=True)
        with zipfile.ZipFile(apk) as android:
            inspect_archive(android)
            required_endpoints(android, ("lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libsmartvpn_host.so"))
    manifest = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files)
    checksum_name = "signer-dev50-SHA256SUMS.txt" if marker else "SHA256SUMS.txt"
    (args.dist / (base + checksum_name)).write_bytes(manifest.encode("ascii"))
    print(manifest, end="")


if __name__ == "__main__":
    main()
