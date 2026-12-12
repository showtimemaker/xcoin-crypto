[CmdletBinding()]
param(
    [switch]$Shared,
    [ValidateSet("Debug", "Release")]
    [string]$BuildType = "Release",
    [string]$BuildDir,
    [string]$InstallPrefix,
    [switch]$Help
)

if ($Help) {
    @"
Usage: build.ps1 [options]

Build the xcoin-crypto C library.

Options:
  -Shared                 Build a shared library instead of a static library
  -BuildType Debug        Configure a Debug build
  -BuildDir PATH          Set the CMake build directory
  -InstallPrefix PATH     Install the library after building
"@
    exit 0
}

$libraryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $BuildDir = Join-Path $libraryRoot "build\xcoin-crypto"
}

$cmakeCommand = Get-Command cmake -ErrorAction Stop
$sharedValue = if ($Shared) { "ON" } else { "OFF" }

& $cmakeCommand.Source `
    -S $libraryRoot `
    -B $BuildDir `
    "-DBUILD_TESTING=ON" `
    "-DBUILD_SHARED_LIBS=$sharedValue" `
    "-DCMAKE_BUILD_TYPE=$BuildType"
if ($LASTEXITCODE -ne 0) {
    throw "CMake configure failed with exit code $LASTEXITCODE"
}

& $cmakeCommand.Source --build $BuildDir --config $BuildType --parallel
if ($LASTEXITCODE -ne 0) {
    throw "CMake build failed with exit code $LASTEXITCODE"
}

if (-not [string]::IsNullOrWhiteSpace($InstallPrefix)) {
    & $cmakeCommand.Source --install $BuildDir --config $BuildType --prefix $InstallPrefix
    if ($LASTEXITCODE -ne 0) {
        throw "CMake install failed with exit code $LASTEXITCODE"
    }
}
