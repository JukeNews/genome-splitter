# Proposed R4 component gate, Windows execution pending. Separate from compiler fixture.
param(
  [Parameter(Mandatory=$true)][ValidateSet('xeno-r1-023','genome-oracle-024')][string]$Profile,
  [Parameter(Mandatory=$true)][ValidateSet('windows-2025','windows-11-arm')][string]$HostLabel,
  [Parameter(Mandatory=$true)][string]$Scratch,
  [Parameter(Mandatory=$true)][string]$Checkout
)
$ErrorActionPreference = 'Stop'
$Kit = Join-Path (Split-Path -Parent $PSScriptRoot) 'windows'
$Version = if ($Profile -eq 'xeno-r1-023') { '0.0.23' } else { '0.0.24' }
$Proof = Join-Path $Scratch 'proof'
$Archive = Join-Path $Scratch "blood-$Version-windows-x86_64.zip"
if (!(Test-Path -LiteralPath (Join-Path $Proof 'receipt.json'))) { throw 'Missing actual first-stage compiler fixture receipt' }
$VsWhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path -LiteralPath $VsWhere)) { throw 'Microsoft C++ build tools missing: no native qualification' }
$VS = (& $VsWhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
if (!$VS) { throw 'Visual Studio x64 target toolchain not installed; no native qualification' }
$DevCmd = Join-Path $VS 'Common7\Tools\VsDevCmd.bat'
$HostArch = if ($HostLabel -eq 'windows-11-arm') { 'arm64' } else { 'x64' }
# This is only linker/toolchain setup, not host-architecture evidence.
$Setup = 'call "{0}" -no_logo -arch=x64 -host_arch={1} >nul && set' -f $DevCmd,$HostArch
$Lines = & $env:ComSpec /d /c $Setup
if ($LASTEXITCODE -ne 0) { throw 'x64-target Visual Studio environment initialization failed; no native qualification' }
$Allowed = 'PATH','INCLUDE','LIB','LIBPATH','VSINSTALLDIR','VCINSTALLDIR','VCToolsInstallDir','WindowsSdkDir','WindowsSDKVersion','UniversalCRTSdkDir','UCRTVersion','VSCMD_ARG_TGT_ARCH'
foreach ($Line in $Lines) {
  if ($Line -match '^([^=]+)=(.*)$' -and $Allowed -contains $Matches[1]) {
    [Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')
  }
}
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64') { throw 'Wrong SDK target architecture' }
$Clang = Get-Command clang.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
Get-Command lld-link.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1 | Out-Null
$env:BLOOD_CC = $Clang.Source
# setup-python supplies a single x64 interpreter, even when WindowsApps also has an alias.
if ([string]::IsNullOrWhiteSpace($env:pythonLocation)) { throw 'setup-python interpreter location missing' }
$Python = Join-Path $env:pythonLocation 'python.exe'
if (!(Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'setup-python interpreter missing' }
& $Python -c 'import sys; assert sys.version_info >= (3,11)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.11+ required' }
$Output = Join-Path $Scratch 'component'
& $Python (Join-Path $PSScriptRoot 'run_windows_component.py') --profile $Profile --host $HostLabel --checkout $Checkout --foundation-dir $Kit --generic-proof $Proof --archive $Archive --out $Output
$Status = $LASTEXITCODE
$Receipt = Join-Path $Output 'receipt.json'
# Public-runner review surface receives only the sanitized receipt, never executable or raw logs.
if (Test-Path -LiteralPath $Receipt) {
  $r = Get-Content -LiteralPath $Receipt -Raw | ConvertFrom-Json
  $stage = if ($r.current_stage) { [string]$r.current_stage } else { 'initialization-or-complete' }
  if ($stage -notmatch '^[a-zA-Z0-9./-]{1,80}
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value '### Experimental component Windows known-answer (not full application/release certification)'
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value '~~~json'
  Get-Content -LiteralPath $Receipt | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value '~~~'
}
exit $Status
) { $stage = 'unspecified' }
  Write-Host ("Verified gate state: stage={0} result={1} exit={2} osError={3}" -f $stage,$r.qualification,$Status,$r.windows_error_code)
}
if ($env:GITHUB_STEP_SUMMARY -and (Test-Path -LiteralPath $Receipt)) {
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value '### Experimental component Windows known-answer (not full application/release certification)'
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value '~~~json'
  Get-Content -LiteralPath $Receipt | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value '~~~'
}
exit $Status
