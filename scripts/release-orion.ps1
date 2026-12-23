# Builds, signs and checks the Orion MSI on Windows.
#
# Called by `scripts/release.py build orion` from WSL, in a checkout on the
# Windows disk. Every prerequisite is reported at once, before compiling.
# ASCII only: Windows PowerShell 5.1 reads a file without BOM as ANSI.
param(
    [Parameter(Mandatory = $true)]
    [string]$Keyring
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repo = Split-Path -Parent $PSScriptRoot
$problems = @()

# A shell started by WSL may predate setup-orion-signing.ps1: read the account's
# variables rather than the inherited ones.
foreach ($name in @("ORION_SIGNING_CERT_SHA1", "ORION_TIMESTAMP_URL", "TAURI_WINDOWS_SIGNTOOL_PATH")) {
    $value = [Environment]::GetEnvironmentVariable($name, "User")
    if ([string]::IsNullOrWhiteSpace($value)) {
        $problems += "$name is not set: run scripts\setup-orion-signing.ps1"
    }
    Set-Item -Path "Env:$name" -Value ([string]$value)
}
# Never inherit the test-only bypass of sign-orion.ps1.
Remove-Item -Path Env:ORION_UNSIGNED_FOR_OFFLINE_SIGNING -ErrorAction SilentlyContinue

$expected = ([string]$env:ORION_SIGNING_CERT_SHA1).Replace(" ", "").ToUpperInvariant()
if ($expected -ne "") {
    $certificate = Get-Item -Path "Cert:\CurrentUser\My\$expected" -ErrorAction SilentlyContinue
    if ($null -eq $certificate -or -not $certificate.HasPrivateKey) {
        $problems += "signing certificate $expected is missing, or has no private key"
    } elseif ($certificate.NotAfter -le (Get-Date)) {
        $problems += "signing certificate $expected expired on $($certificate.NotAfter.ToString('u'))"
    }
}

function Test-Tool([string]$Name, [string[]]$Arguments, [string]$Minimum, [string]$Fix) {
    $found = $null
    if ($null -ne (Get-Command $Name -ErrorAction SilentlyContinue)) {
        $found = [regex]::Match((& $Name @Arguments | Out-String), '\d+\.\d+\.\d+').Value
    }
    if ([string]::IsNullOrEmpty($found)) {
        return "$Name was not found, $Minimum or later is required: $Fix"
    }
    if ([version]$found -lt [version]$Minimum) {
        return "$Name $found is too old, $Minimum or later is required: $Fix"
    }
}
$rust = [regex]::Match((Get-Content -Raw "$repo\Cargo.toml"), '(?m)^rust-version = "([\d.]+)"').Groups[1].Value
$node = [regex]::Match((Get-Content -Raw "$repo\apps\orion\package.json"), '"node": ">=([\d.]+)"').Groups[1].Value
$problems += @(Test-Tool "rustc" @("+stable", "--version") $rust "rustup update stable")
$problems += @(Test-Tool "node" @("--version") $node "winget install OpenJS.NodeJS")

if ($problems.Count -gt 0) {
    [Console]::Error.WriteLine("Orion cannot be built on this Windows account:")
    $problems | ForEach-Object { [Console]::Error.WriteLine("  - $_") }
    exit 1
}

$env:HELIOS_PUBLISHER_KEYRING_PATH = $Keyring
# The repository is public: panic messages must not carry the account name.
$env:RUSTFLAGS = "--remap-path-prefix=$repo=orion --remap-path-prefix=$env:USERPROFILE=home"

# An installer of an earlier version would be picked up with this one.
$msi = Join-Path $repo "target\release\bundle\msi"
if (Test-Path -LiteralPath $msi) {
    Remove-Item -LiteralPath $msi -Recurse -Force
}

Push-Location $repo
try {
    & cargo +stable xtask orion-msi
    if ($LASTEXITCODE -ne 0) {
        throw "cargo xtask orion-msi failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

# Same checks as the private signing workflow (.github/orion-signing.yml.example).
$installers = @(Get-ChildItem -Path $msi -Filter *.msi)
if ($installers.Count -eq 0) {
    throw "No MSI was produced."
}
foreach ($installer in $installers) {
    $signature = Get-AuthenticodeSignature -LiteralPath $installer.FullName
    if ($signature.Status -ne "Valid" -or
        $null -eq $signature.TimeStamperCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $expected) {
        throw "$($installer.Name) is unsigned, badly signed, not timestamped or signed by another certificate."
    }
}
