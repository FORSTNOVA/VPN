<#
.SYNOPSIS
  Builds the Android Rust libraries and packages the Flutter app.

.DESCRIPTION
  The Rust host, engine, core and store are built for the selected ABIs before
  running Flutter. Use -ParallelBuild for the separate migration app or
  -Dev50Upgrade for an in-place update signed with the original dev.50 key.
  The default release profile is dev50. Select dev51 for compatible updates
  to dev.51-56 first-release APKs. Both profiles support -ParallelBuild.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File android.ps1 -Release
  powershell -ExecutionPolicy Bypass -File android.ps1 -Release -ParallelBuild
  powershell -ExecutionPolicy Bypass -File android.ps1 -Release -Dev50Upgrade
  powershell -ExecutionPolicy Bypass -File android.ps1 -Release -SigningProfile dev51
  powershell -ExecutionPolicy Bypass -File android.ps1 -Abi arm64-v8a,x86_64
#>
[CmdletBinding()]
param(
  [string[]]$Abi = @('arm64-v8a'),
  [string]$NdkVersion = '27.2.12479018',
  [string]$ApiLevel = '26',
  [switch]$NoPub,
  [switch]$Release,
  [switch]$ParallelBuild,
  [switch]$Dev50Upgrade,
  [ValidateSet('dev50','dev51')]
  [string]$SigningProfile = 'dev50',
  [switch]$Offline
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$frontend = Join-Path $root 'frontend'
$tools = Join-Path $root '.tools'
$jniLibs = Join-Path $tools 'distribution-native/android/Rust'
$Abi = @($Abi | ForEach-Object { $_ -split ',' } | Select-Object -Unique)
if ($Dev50Upgrade -and $SigningProfile -ne 'dev50') {
  throw 'The dev.50 upgrade requires the dev50 signing profile.'
}
if ($Dev50Upgrade -and ($ParallelBuild -or -not $Release -or ($Abi -join ',') -ne 'arm64-v8a')) {
  throw 'The dev.50 upgrade requires a standard ARM64 release build.'
}

$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
$ndkBin = Join-Path $sdk "ndk\$NdkVersion\toolchains\llvm\prebuilt\windows-x86_64\bin"
if (-not (Test-Path $ndkBin)) { throw "no NDK at $ndkBin; pass -NdkVersion for one that is installed" }

$supportedAbis = @('arm64-v8a', 'x86_64')
foreach ($requestedAbi in $Abi) {
  if ($requestedAbi -cnotin $supportedAbis) { throw "unknown ABI $requestedAbi (expected $($supportedAbis -join ', '))" }
}

if (Test-Path -LiteralPath $jniLibs) {
  $nativeRoot = (Resolve-Path -LiteralPath $jniLibs).Path
  foreach ($dir in Get-ChildItem -LiteralPath $nativeRoot -Directory -Force) {
    if ($dir.Name -in ($supportedAbis + @('armeabi-v7a', 'x86')) -and $dir.Name -notin $Abi) {
      if ($dir.Parent.FullName -ne $nativeRoot -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unsafe ABI cleanup path: $($dir.FullName)"
      }
      Remove-Item -LiteralPath $dir.FullName -Recurse -Force
    }
  }
}

foreach ($oneAbi in $Abi) {
  # The variable is not called $abi on purpose: PowerShell gives a loop variable
  # the type of the collection it walks, and the parameter $Abi is [string[]], so
  # $abi would hold the whole array on every iteration.
  $arch = ''
  $clang = ''
  switch ($oneAbi) {
    'arm64-v8a' { $arch = 'arm64'; $clang = 'aarch64-linux-android' }
    'x86_64'    { $arch = 'amd64'; $clang = 'x86_64-linux-android' }
  }

  $out = Join-Path $jniLibs $oneAbi
  New-Item -ItemType Directory -Path $out -Force | Out-Null
  $env:CC = Join-Path $ndkBin ($clang + $ApiLevel + '-clang.cmd')

  & "$root/backend-rust/build-distribution.ps1" -Destination $out -Platform $oneAbi -Compiler $env:CC -Offline:$Offline
  Remove-Item -LiteralPath (Join-Path $out 'libsmartvpn.so') -Force -ErrorAction SilentlyContinue
}

Write-Host '== package =='
Push-Location $frontend
try {
  $mode = if ($Release) { '--release' } else { '--debug' }
  $targetPlatforms = ($Abi | ForEach-Object {
    switch ($_) {
      'arm64-v8a' { 'android-arm64' }
      'x86_64' { 'android-x64' }
    }
  }) -join ','
  $options=@("--android-project-arg=smartvpnNativeDir=$jniLibs",
             "--android-project-arg=smartvpnAndroidAbi=$($Abi -join ',')",
             "--android-project-arg=smartvpnRustCoreEnabled=true",
             "--android-project-arg=disable-abi-filtering=true")
  if($ParallelBuild){$options+="--android-project-arg=smartvpnParallel=true"}
  if($Release){$options+="--android-project-arg=smartvpnSigningProfile=$($SigningProfile.ToLowerInvariant())"}
  if($Dev50Upgrade){$options+="--android-project-arg=smartvpnDev50Upgrade=true"}
  if($NoPub){$options+='--no-pub'}
  & (Join-Path $tools 'flutter/bin/flutter.bat') build apk $mode "--target-platform=$targetPlatforms" @options
  if ($LASTEXITCODE -ne 0) { throw 'the Flutter build failed' }

} finally {
  Pop-Location
}

$variant=if($Release){'release'}else{'debug'}
$apk=Get-Item (Join-Path $frontend "build/app/outputs/flutter-apk/app-$variant.apk")
& python "$root/backend-rust/verify_distribution_apk.py" $apk.FullName Rust ($Abi -join ',')
if($LASTEXITCODE){throw 'APK backend/ABI verification failed'}
$version=(Select-String -Path "$frontend/pubspec.yaml" -Pattern '^version:\s*([\w.-]+)').Matches[0].Groups[1].Value
$out=Join-Path $root 'dist/android'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$filename = if ($Dev50Upgrade) {
  "SmartVPN-$version-android-arm64-dev50-upgrade.apk"
} elseif ($Release -and ($Abi -join ',') -eq 'arm64-v8a') {
  $kind=if($ParallelBuild){'-parallel'}else{''}
  $suffix=if($SigningProfile -eq 'dev50'){'-signer-dev50'}else{''}
  "SmartVPN-$version-android-arm64$kind$suffix.apk"
} else {
  $variantName = if($ParallelBuild){"$variant-parallel"}else{$variant}
  if($Release){$variantName+="-signer-$($SigningProfile.ToLowerInvariant())"}
  "SmartVPN-$version-$variantName-$($Abi -join '_').apk"
}
$dest=Join-Path $out $filename
Copy-Item -LiteralPath $apk.FullName -Destination $dest -Force
Write-Output "package: $dest"
