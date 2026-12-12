[CmdletBinding()]
param(
    [switch]$Shared,
    [ValidateSet("Debug", "Release")]
    [string]$BuildType = "Release",
    [string]$BuildDir,
    [switch]$Help
)

if ($Help) {
    @"
Usage: test.ps1 [options]

Build and test xcoin-crypto.

Options:
  -Shared                 Test the shared-library configuration
  -BuildType Debug        Configure a Debug build
  -BuildDir PATH          Set the CMake build directory
"@
    exit 0
}

$libraryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $BuildDir = Join-Path $libraryRoot "build\xcoin-crypto"
}

$buildArgs = @{
    BuildType = $BuildType
    BuildDir = $BuildDir
}
if ($Shared) {
    $buildArgs.Shared = $true
}

& (Join-Path $PSScriptRoot "build.ps1") @buildArgs
if ($LASTEXITCODE -ne 0) {
    throw "xcoin-crypto build failed with exit code $LASTEXITCODE"
}

$ctestCommand = Get-Command ctest -ErrorAction Stop
& $ctestCommand.Source --test-dir $BuildDir -C $BuildType --output-on-failure
if ($LASTEXITCODE -ne 0) {
    throw "CTest failed with exit code $LASTEXITCODE"
}
