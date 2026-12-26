# Build an unsigned archive without touching a signed deployment ZIP.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
python (Join-Path $Root "scripts/build_lambda_package.py")
if ($LASTEXITCODE -ne 0) { throw "Linux Lambda build failed" }
