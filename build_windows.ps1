param(
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$ToolRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$NestedRepoRoot = (Resolve-Path (Join-Path $ToolRoot "..\..")).Path
$RepoRoot = if (Test-Path -LiteralPath (Join-Path $NestedRepoRoot "settings.gradle.kts")) {
    $NestedRepoRoot
} else {
    $ToolRoot
}
$ArtifactRoot = Join-Path $RepoRoot "artifacts\sas-to-ths2-converter"
$WorkRoot = Join-Path $ToolRoot "build\pyinstaller"

if (-not $SkipInstall) {
    python -m pip install -r (Join-Path $ToolRoot "requirements-build.txt")
}

python -m pytest (Join-Path $ToolRoot "tests") -q

python -m PyInstaller `
    --noconfirm `
    --clean `
    --windowed `
    --onedir `
    --name "SAS-to-THS2-Converter" `
    --paths (Join-Path $ToolRoot "src") `
    --distpath $ArtifactRoot `
    --workpath (Join-Path $WorkRoot "gui") `
    --specpath (Join-Path $WorkRoot "spec") `
    (Join-Path $ToolRoot "src\sas_to_ths2\ui\app.py")

python -m PyInstaller `
    --noconfirm `
    --clean `
    --console `
    --onefile `
    --name "sas-to-ths2-cli" `
    --paths (Join-Path $ToolRoot "src") `
    --distpath (Join-Path $ArtifactRoot "SAS-to-THS2-Converter") `
    --workpath (Join-Path $WorkRoot "cli") `
    --specpath (Join-Path $WorkRoot "spec") `
    (Join-Path $ToolRoot "src\sas_to_ths2\cli.py")

Copy-Item -LiteralPath (Join-Path $ToolRoot "README.md") -Destination (Join-Path $ArtifactRoot "SAS-to-THS2-Converter\README.txt") -Force
Write-Host "Build ready: $ArtifactRoot\SAS-to-THS2-Converter"
