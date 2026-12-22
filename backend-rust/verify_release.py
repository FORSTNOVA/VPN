"""Check Windows and the selected Android signing tracks before writing SHA-256 sums."""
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
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--android-track", choices=("current", "dev50", "both"), default="current",
                           help="check the original release filenames, the dev50-upgrade APK, or both")
    selection.add_argument("--signing-profile", choices=("dev50", "dev51"),
                           help="check the standard and parallel APKs for the chosen certificate")
    parser.add_argument("--previous-dev50-apk", type=Path, action="append",
                        help="reference APK for the dev.50 signing track, repeat to check multiple upgrades")
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if args.android_track == "dev50" and args.previous_apk:
        parser.error("--previous-apk is for the current signing track")
    if args.android_track == "current" and args.previous_dev50_apk:
        parser.error("--previous-dev50-apk requires --android-track dev50 or both")
    if args.android_track in ("dev50", "both") and not args.previous_dev50_apk:
        parser.error("provide --previous-dev50-apk to verify the in-place upgrade")
    pubspec = (ROOT / "frontend/pubspec.yaml").read_text(encoding="utf-8")
    version, count = re.search(r"(?m)^version:\s*([\w.-]+)\+(\d+)", pubspec).groups()
    require((ROOT / "smartvpn-rust/WINDOWS_VERSION").read_text().strip() == version,
            "Windows version must match pubspec.yaml")
    signer = signing_certificate("dev51")
    dev50_signer = signing_certificate("dev50")
    require(signer != dev50_signer, "Android signing tracks must use distinct certificates")
    base = "SmartVPN-" + version + "-"
    files = [args.dist / (base + "windows-x64.zip")]
    variants = []
    paired_dev50 = args.signing_profile == "dev50"
    pair_signer = dev50_signer if paired_dev50 else signer
    if args.android_track in ("current", "both"):
        marker = "-signer-dev50" if paired_dev50 else ""
        variants.extend([(f"android-arm64{marker}.apk", STANDARD, pair_signer),
                         (f"android-arm64-parallel{marker}.apk", STANDARD + ".parallel", pair_signer)])
    if args.android_track in ("dev50", "both"):
        variants.append(("android-arm64-dev50-upgrade.apk", STANDARD, dev50_signer))
        for previous in args.previous_dev50_apk:
            old, code, _ = android_metadata(previous, args.build_tools, dev50_signer)
            require(old == STANDARD and int(count) > code, f"not a dev.50 track upgrade from {previous.name}")
    if args.previous_apk:
        old, code, _ = android_metadata(args.previous_apk, args.build_tools, pair_signer)
        require(old == STANDARD and int(count) > code, "not an Android upgrade")
    with zipfile.ZipFile(files[0]) as win:
        inspect_archive(win)
        require("portable.txt" in win.namelist(), "Windows package is not portable")
        require(f"{version}+{count}".encode("utf-16le") in win.read("smartvpn_windows.exe"),
                "Windows runner version mismatch")
        require(version.encode() in win.read("smartvpn-service-current.exe"),
                "Windows backend version mismatch")
        required_endpoints(win, ("data/app.so", "smartvpn-service-current.exe"))
    for suffix, package, expected_signer in variants:
        apk = args.dist / (base + suffix)
        require(android_metadata(apk, args.build_tools, expected_signer) == (package, int(count), version),
                f"incorrect application ID or version: {apk.name}")
        verify_apk(apk, "Rust", ["arm64-v8a"])
        subprocess.run([str(args.build_tools / ("zipalign.exe" if os.name == "nt" else "zipalign")),
                        "-c", "-P", "16", "4", str(apk)], check=True)
        with zipfile.ZipFile(apk) as android:
            inspect_archive(android)
            required_endpoints(android, ("lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libsmartvpn_host.so"))
        files.append(apk)
    manifest = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files)
    checksum_name = "signer-dev50-SHA256SUMS.txt" if paired_dev50 else "SHA256SUMS.txt"
    (args.dist / (base + checksum_name)).write_bytes(manifest.encode("ascii"))
    print(manifest, end="")


if __name__ == "__main__":
    main()
