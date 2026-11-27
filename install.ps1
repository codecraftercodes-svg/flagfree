<#
.SYNOPSIS
    Install, update, or uninstall the portable FlagFree Antigravity skill into a target repository.
.EXAMPLE
    .\install.ps1 -Target "C:\path\to\your-app"
    .\install.ps1 -Action update -Target "C:\path\to\your-app"
    .\install.ps1 -Action uninstall -Target "C:\path\to\your-app"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,

    [ValidateSet("install", "update", "uninstall")]
    [string]$Action = "install",

    [switch]$SkipNpmCi,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$InstallerPy = Join-Path $PSScriptRoot ".agents\skills\flagfree\scripts\install.py"
if (-not (Test-Path $InstallerPy)) {
    Write-Error "FlagFree installer script not found at $InstallerPy"
    exit 1
}

$pyArgs = @($InstallerPy, $Action, "--target", $Target)
if ($SkipNpmCi) {
    $pyArgs += "--skip-npm-ci"
}
if ($Force) {
    $pyArgs += "--force"
}

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    $pythonCmd = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $pythonCmd) {
    Write-Error "Python (>= 3.10) is required on PATH."
    exit 1
}

& $pythonCmd.Source @pyArgs
exit $LASTEXITCODE
