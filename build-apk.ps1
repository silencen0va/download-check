param(
    [string]$Sdk = $env:ANDROID_HOME,
    [string]$Jdk = $env:JAVA_HOME
)

$ErrorActionPreference = 'Stop'

function Invoke-Tool([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path -Leaf $Executable) exited with code $LASTEXITCODE."
    }
}

if (-not $Sdk) {
    $Sdk = $env:ANDROID_SDK_ROOT
}
if (-not $Sdk) {
    $Sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
}
if (-not $Jdk) {
    $java = Get-Command javac.exe -ErrorAction SilentlyContinue
    if ($java) {
        $Jdk = Split-Path -Parent (Split-Path -Parent $java.Source)
    }
}
if (-not $Jdk -or -not (Test-Path -LiteralPath (Join-Path $Jdk 'bin\javac.exe'))) {
    throw 'Set JAVA_HOME or pass -Jdk with the path to a JDK (17 or newer).'
}

$Sdk = (Resolve-Path -LiteralPath $Sdk).Path
$Jdk = (Resolve-Path -LiteralPath $Jdk).Path
$platform = Join-Path $Sdk 'platforms\android-35\android.jar'
if (-not (Test-Path -LiteralPath $platform)) {
    throw 'Install Android SDK Platform 35 using the Android SDK Manager.'
}

$buildTools = Get-ChildItem -LiteralPath (Join-Path $Sdk 'build-tools') -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' -and
                   (Test-Path -LiteralPath (Join-Path $_.FullName 'd8.bat')) -and
                   (Test-Path -LiteralPath (Join-Path $_.FullName 'apksigner.bat')) } |
    Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
if (-not $buildTools) {
    throw 'Install the Android SDK Build-Tools using the Android SDK Manager.'
}

$source = Join-Path $PSScriptRoot 'app\src\main'
$build = Join-Path $PSScriptRoot '.build'
$work = Join-Path $build ([guid]::NewGuid().ToString('N'))
$symbols = Join-Path $work 'generated'
$classes = Join-Path $work 'classes'
$dex = Join-Path $work 'dex'
New-Item -ItemType Directory -Path $symbols, $classes, $dex -Force | Out-Null
$resources = Join-Path $work 'res.zip'
$manifest = Join-Path $work 'AndroidManifest.xml'
$unsigned = Join-Path $work 'unsigned.apk'
$aligned = Join-Path $work 'aligned.apk'
$signed = Join-Path $work 'signed.apk'
$keystore = Join-Path $build 'debug.keystore'
$output = Join-Path $PSScriptRoot 'DownloadCheck.apk'
$originalJava = $env:JAVA_HOME
$env:JAVA_HOME = $Jdk
try {
    $manifestXml = [xml](Get-Content -LiteralPath (Join-Path $source 'AndroidManifest.xml') -Raw)
    $manifestXml.DocumentElement.SetAttribute('package', 'app.downloadcheck')
    $manifestXml.Save($manifest)
    $aapt = Join-Path $buildTools.FullName 'aapt2.exe'
    Invoke-Tool $aapt @('compile', '--dir', (Join-Path $source 'res'), '-o', $resources)
    Invoke-Tool $aapt @('link', '-o', $unsigned, '-I', $platform,
        '--manifest', $manifest, '--java', $symbols,
        '--min-sdk-version', '30', '--target-sdk-version', '35',
        '--version-code', '4', '--version-name', '0.4.0', $resources)

    $files = (Get-ChildItem -LiteralPath (Join-Path $source 'java'), $symbols -Filter '*.java' -Recurse).FullName
    Invoke-Tool (Join-Path $Jdk 'bin\javac.exe') (@('--release', '11', '-encoding', 'UTF-8',
        '-classpath', $platform, '-d', $classes) + $files)
    $bytecode = (Get-ChildItem -LiteralPath $classes -Filter '*.class' -Recurse).FullName
    Invoke-Tool (Join-Path $buildTools.FullName 'd8.bat') (@('--lib', $platform,
        '--min-api', '30', '--output', $dex) + $bytecode)
    Invoke-Tool (Join-Path $Jdk 'bin\jar.exe') @('uf', $unsigned, '-C', $dex, 'classes.dex')
    Invoke-Tool (Join-Path $buildTools.FullName 'zipalign.exe') @('-f', '4', $unsigned, $aligned)

    if (-not (Test-Path -LiteralPath $keystore)) {
        Invoke-Tool (Join-Path $Jdk 'bin\keytool.exe') @('-genkeypair', '-noprompt', '-storetype', 'JKS',
            '-keystore', $keystore, '-storepass', 'android', '-keypass', 'android',
            '-alias', 'androiddebugkey', '-keyalg', 'RSA', '-keysize', '2048',
            '-validity', '10000', '-dname', 'CN=Android Debug,O=Android,C=US')
    }
    $signer = Join-Path $buildTools.FullName 'apksigner.bat'
    Invoke-Tool $signer @('sign', '--ks', $keystore, '--ks-key-alias', 'androiddebugkey',
        '--ks-pass', 'pass:android', '--key-pass', 'pass:android', '--out', $signed, $aligned)
    Invoke-Tool $signer @('verify', '--verbose', $signed)
    Copy-Item -LiteralPath $signed -Destination $output -Force
    Write-Output $output
} finally {
    $env:JAVA_HOME = $originalJava
}
