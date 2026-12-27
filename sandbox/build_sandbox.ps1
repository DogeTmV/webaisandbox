param(
    [string]$Runtime = "docker",
    [int]$InstallNode = 0
)
$ErrorActionPreference = "Stop"
Write-Host "Building web-ai-sandbox:latest using $Runtime (INSTALL_NODE=$InstallNode)..."
& $Runtime build --build-arg "INSTALL_NODE=$InstallNode" -t web-ai-sandbox:latest -f sandbox/Dockerfile sandbox
Write-Host "Done. Sandbox image web-ai-sandbox:latest is ready."
