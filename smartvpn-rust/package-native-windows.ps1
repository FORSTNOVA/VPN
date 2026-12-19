param([string[]]$CargoOptions=@(), [string]$OutputZip)
. "$PSScriptRoot/build-env.ps1"
$env:CARGO_TARGET_DIR = Join-Path $env:CARGO_TARGET_DIR 'native-windows'
$version=(Get-Content "$PSScriptRoot/WINDOWS_VERSION").Trim()
$manifest="$PSScriptRoot/Cargo.toml"
$crate="smartvpn-native-windows"
$tree=cargo tree @CargoOptions --locked --manifest-path $manifest -p $crate -e normal --prefix none
Check-Exit "Resolve native service dependencies"
if (($tree -match '^clash-lib ') -or !($tree -match '^smartvpn-engine v')) { throw 'Unexpected native service dependency graph' }
cargo build @CargoOptions --locked --release --manifest-path $manifest -p $crate
Check-Exit "Build native Windows service"
$service="$env:CARGO_TARGET_DIR/release/$crate.exe"
$repo=Split-Path $PSScriptRoot
. "$PSScriptRoot/stage-client.ps1"
$work = Join-Path $env:TEMP 'phase4c-windows-tools'
Copy-Tree "$repo/.tools/flutter" "$work/flutter"
Copy-Tree "$env:LOCALAPPDATA/Pub/Cache" "$work/pub"
$env:PUB_CACHE="$work/pub"
$env:FLUTTER_SUPPRESS_ANALYTICS='true'
$env:CI='true'
$env:APPDATA="$work/appdata"
$env:LOCALAPPDATA="$work/localappdata"
# MSBuild FileTracker cannot create nested tracking logs under long paths.
$project=New-Item -ItemType Directory "$PSScriptRoot/.build/win-$([guid]::NewGuid().ToString('N').Substring(0,8))"
foreach ($folder in 'assets','lib','windows'){
    Copy-Tree "$repo/frontend/$folder" "$project/$folder" @('/XD','ephemeral')
}
Copy-Item "$repo/frontend/pubspec.yaml","$repo/frontend/pubspec.lock","$repo/frontend/.metadata" $project
$version=(Get-Content "$PSScriptRoot/WINDOWS_VERSION").Trim()
$buildVersion=([regex]::Match([IO.File]::ReadAllText("$repo/frontend/pubspec.yaml"),'(?m)^version: ([^\r\n]+)').Groups[1].Value).Trim()
if ($buildVersion.Split('+')[0] -ne $version) { throw 'Windows runtime and shared frontend versions differ' }
$manifest="$project/pubspec.yaml"
$spec=[IO.File]::ReadAllText($manifest)
if ([regex]::Matches($spec,'(?m)^version: [^\r\n]+').Count -ne 1) { throw 'Expected one Flutter package version' }
[IO.File]::WriteAllText($manifest,[regex]::Replace($spec,'(?m)^version: [^\r\n]+',"version: $buildVersion"))
$env:DOTNET_CLI_HOME=$work
$env:MSBUILDDISABLENODEREUSE='1'
Set-DirectClient $project.FullName
Push-Location $project.FullName
try {
    & "$work/flutter/bin/flutter.bat" pub get --offline
    Check-Exit 'flutter pub get'
    & "$work/flutter/bin/flutter.bat" build windows --release --no-pub
    Check-Exit 'Flutter Windows release bundle'
} finally { Pop-Location }
$release="$project/build/windows/x64/runner/Release"
if ((Get-Item "$release/smartvpn_windows.exe").VersionInfo.ProductVersion -ne $buildVersion) { throw 'Windows runner product version differs from VERSION' }
$stage=New-Item -ItemType Directory "$env:TEMP/windows-package-$([guid]::NewGuid())"
foreach ($name in 'smartvpn_windows.exe','flutter_windows.dll','data'){
    Copy-Item -LiteralPath "$release/$name" -Destination $stage -Recurse
}
$stagedService = Join-Path $stage 'smartvpn-service-current.exe'
python -I -B "$PSScriptRoot/redact-native-path.py" $service $stagedService
Check-Exit 'Remove native compiler profile paths'
Copy-Item -LiteralPath "$repo/.tools/gopath/pkg/mod/github.com/metacubex/sing-tun@v0.4.24/internal/wintun/amd64/wintun.dll" -Destination "$stage/wintun.dll"
New-Item -ItemType Directory "$stage/LICENSES" | Out-Null
Copy-Item "$PSScriptRoot/vendor/clash-rs/LICENSE" "$stage/LICENSES/Apache-2.0-clash-rs.txt"
Copy-Item "$repo/frontend/android/app/src/main/assets/licenses/BSD-3-Clause-BoringTun.txt" "$stage/LICENSES/"
Copy-Item "$repo/backend-rust/vendor/smoltcp/LICENSE-0BSD.txt" "$stage/LICENSES/0BSD-smoltcp.txt"
New-Item -ItemType File "$stage/portable.txt" | Out-Null
[IO.File]::WriteAllLines("$stage/README-rust-pure.txt", @(
    "SmartVPN $version | Windows x64 | smartvpn-engine",
    "Extract this ZIP to a separate folder. Start smartvpn_windows.exe as administrator for Wintun. Portable settings are stored in SmartVPN-data."
))
$dist=New-Item -Force -ItemType Directory "$PSScriptRoot/dist"
$zip=if($OutputZip){$OutputZip}else{"$dist/SmartVPN-$version-native-only-windows-x64.zip"}
$temp="$($stage.FullName).zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage.FullName,$temp)
python -I -B "$PSScriptRoot/tests/verify_pure_packages.py" $temp --service $stagedService --kernel smartvpn-engine
Check-Exit 'Verify native Windows package'
Copy-Item $temp $zip -Force
