<#
.SYNOPSIS
  Assembles the portable bundle: one zip the recipient can unzip and run.

.DESCRIPTION
  Builds both halves first, then stages the window, the local service, the Rust
  host/engine libraries, the Windows proxy helper and wintun.dll, plus the
  licence material and a short start-here note. wintun.dll is taken from the
  local installation; pass -AllowMissingKernel if you want to package without it.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File package.ps1
#>
[CmdletBinding()]
param(
  [string]$OutputDir = '',
  [string]$ReleaseDir = '',
  [switch]$SkipBuild,
  [switch]$SkipFrontendBuild,
  [string]$RustHostPath = '',
  [switch]$AllowMissingKernel
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$frontend = Join-Path $root 'frontend'
$backend = Join-Path $root 'backend'
$tools = Join-Path $root '.tools'
$release = Join-Path $frontend 'build\windows\x64\runner\Release'
if ($ReleaseDir) {
  if (-not $SkipBuild) { throw '-ReleaseDir requires -SkipBuild (an already built release)' }
  $release = (Resolve-Path -LiteralPath $ReleaseDir).Path
}
$dataDir = Join-Path $env:APPDATA 'SmartVPN'

$version = '0.0.0'
$match = Select-String -Path (Join-Path $frontend 'pubspec.yaml') -Pattern '^version:\s*([\w.-]+)' |
  Select-Object -First 1
if ($match) { $version = $match.Matches.Groups[1].Value }

if (-not $SkipBuild -and -not $SkipFrontendBuild) {
  Write-Host '== window =='
  Push-Location $frontend
  try {
    & (Join-Path $tools 'flutter\bin\flutter.bat') build windows --release
    if ($LASTEXITCODE -ne 0) { throw 'the Flutter build failed' }
  } finally {
    Pop-Location
  }
}

$packageRoot = Join-Path $root ('.stage\package-' + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $packageRoot "SmartVPN-$version"
New-Item -ItemType Directory -Path $stage | Out-Null

Write-Host '== staging =='
# The window, the Flutter runtime and the data folder it reads at startup.
foreach ($name in 'smartvpn_windows.exe', 'flutter_windows.dll', 'data') {
  Copy-Item (Join-Path $release $name) $stage -Recurse
}
# Older Flutter builds emitted a top-level native-assets manifest. Current
# builds keep theirs inside data/flutter_assets; do not require a stale copy.
if (Test-Path -LiteralPath (Join-Path $release 'native_assets.json')) {
  Copy-Item -LiteralPath (Join-Path $release 'native_assets.json') -Destination $stage
}
# The local service, and the helper it shells out to for the Windows proxy.
$serviceName='smartvpn-service-current.exe'
if($SkipBuild){
  $service=Join-Path $release $serviceName
  $metadata=(& (Join-Path $tools 'go/bin/go.exe') version -m $service | Out-String)
  if($metadata -notmatch 'main\.releaseBackend=rust'){throw 'Selected service was not built for the Rust distribution'}
  Copy-Item -LiteralPath $service -Destination $stage
}else{
  $env:GOOS='windows'
  $env:GOARCH='amd64'
  $env:CGO_ENABLED='0'
  $env:GOCACHE=Join-Path $tools 'go-cache'
  $env:GOPATH=Join-Path $tools 'gopath'
  $env:GOTOOLCHAIN='local'
  Push-Location $backend
  try {
    & (Join-Path $tools 'go/bin/go.exe') build -tags rustcore "-ldflags=-s -w -X main.releaseBackend=rust" -o (Join-Path $stage $serviceName) .
    if($LASTEXITCODE){throw 'Service build failed'}
  }finally{Pop-Location}
}
$reader=[IO.BinaryReader]::new([IO.File]::OpenRead((Join-Path $stage $serviceName)))
try {
  if($reader.ReadUInt16() -ne 0x5a4d){throw 'The packaged service is not a Windows executable'}
  $reader.BaseStream.Position=60
  $reader.BaseStream.Position=$reader.ReadInt32()
  if($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664){throw 'The packaged service must be Windows x64'}
}finally{$reader.Dispose()}
if($SkipBuild){
  foreach($file in 'smartvpn_core.dll','smartvpn_store.dll','smartvpn_engine.dll','smartvpn-host.exe'){Copy-Item -LiteralPath (Join-Path $release $file) -Destination $stage}
}else{ & "$root/backend-rust/build-distribution.ps1" -Destination $stage }
if($RustHostPath){
  Copy-Item -LiteralPath (Resolve-Path -LiteralPath $RustHostPath).Path -Destination (Join-Path $stage 'smartvpn-host.exe') -Force
}
Copy-Item (Join-Path $backend 'proxy.ps1') $stage

$wintunSource = Join-Path $dataDir 'wintun.dll'
if (Test-Path $wintunSource) {
  Copy-Item $wintunSource $stage
} else {
  $message = "not found in $dataDir : wintun.dll"
  if ($AllowMissingKernel) {
    Write-Warning "$message - TUN mode will not work until the recipient supplies wintun.dll"
  } else {
    throw "$message - TUN mode requires wintun.dll; put it there first, or pass -AllowMissingKernel"
  }
}

# What the package redistributes, and where its source lives.
$licenses = Join-Path $stage 'LICENSES'
New-Item -ItemType Directory -Path $licenses | Out-Null
Copy-Item (Join-Path $root 'licenses\使用说明.txt') $stage

# The marker that makes this copy self-contained: with it beside the executable,
# everything the service writes — settings, node cache, logs, the database, the
# subscription URL — stays in the data folder in this same directory.
@(
  '便携模式标记文件（portable.txt）',
  '',
  '这个文件的存在表示：本目录是便携版，程序的数据（设置、节点缓存、日志、数据库、',
  '订阅地址）都放在本文件夹的 SmartVPN-data 里，不写进 %APPDATA%。',
  '因此整个文件夹可以随意移动、复制、删除。',
  '',
  '删掉这个文件，程序就会改回把数据放在 %APPDATA%\SmartVPN。'
) | Set-Content -Path (Join-Path $stage 'portable.txt') -Encoding UTF8

@(
  'This package contains the following third-party components.',
  '',
  'wintun (the TUN driver library, wintun.dll)',
  '  Provided by WireGuard LLC and redistributed unmodified under the terms it',
  '  publishes: https://www.wintun.net/',
  '',
  'Flutter and Dart (the application framework: smartvpn_windows.exe,',
  'flutter_windows.dll and data\)',
  '  Licence: BSD-style, plus the licence of every package they bundle. The',
  '  complete notices ship with the application and are the ones it shows on its',
  '  own licence page: data\flutter_assets\NOTICES.Z, compressed.',
  '  Source: https://github.com/flutter/flutter and https://dart.dev',
  '',
  'SmartVPN itself is not covered by these licences.'
) | Set-Content -Path (Join-Path $licenses 'NOTICE.txt') -Encoding ASCII

if ($OutputDir -eq '') { $OutputDir = Join-Path $root 'dist' }
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$zip = Join-Path $OutputDir "SmartVPN-$version-portable.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }

Write-Host '== compressing =='
Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal -Force
$resolvedPackageRoot = (Resolve-Path -LiteralPath $packageRoot).Path
$allowedStageRoot = [IO.Path]::GetFullPath((Join-Path $root '.stage')) + [IO.Path]::DirectorySeparatorChar
if (-not $resolvedPackageRoot.StartsWith($allowedStageRoot, [StringComparison]::OrdinalIgnoreCase)) {
  throw "Refusing cleanup outside .stage: $resolvedPackageRoot"
}
Remove-Item -LiteralPath $resolvedPackageRoot -Recurse -Force

$size = [math]::Round((Get-Item $zip).Length / 1MB, 1)
Write-Host ''
Write-Host "package: $zip ($size MB)"
Write-Host 'contents: smartvpn_windows.exe, flutter_windows.dll, data\,'
Write-Host '          smartvpn-service-current.exe,'
Write-Host '          smartvpn-host.exe, smartvpn_core.dll, smartvpn_store.dll, smartvpn_engine.dll,'
Write-Host '          proxy.ps1, wintun.dll, portable.txt, 使用说明.txt, LICENSES\'
