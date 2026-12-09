<#
.SYNOPSIS
    Silent deployment of the BECETTI SECURITY endpoint agent (MSIX) and enrollment into a tenant.

.DESCRIPTION
    Used by Intune (Win32 app), a GPO startup script, or a one-off elevated shell. It

      1. trusts the signing certificate of the package (sideloading; skipped for Store builds),
      2. installs the MSIX with Add-AppxPackage (no UI),
      3. enrolls the machine with the tenant enrollment token by running
         "Becetti.Security.App.exe --enroll <server-url> <token>", which exits 0 on success,
      4. writes a transcript to %ProgramData%\BecettiSecurity\deploy.log.

    Nothing here is simulated: every step reports the real exit code / error.

.EXAMPLE
    .\Deploy-BecettiAgent.ps1 -MsixPath .\Becetti.Security.msix -CertificatePath .\Becetti.cer `
        -ServerUrl https://api.becetti.example -EnrollmentToken bse_...

.EXAMPLE
    # Intune detection script (returns text when the agent is installed and enrolled)
    .\Deploy-BecettiAgent.ps1 -DetectionScript
#>
[CmdletBinding()]
param(
    [string] $MsixPath,
    [string] $MsixUrl,
    [string] $CertificatePath,
    [string] $ServerUrl,
    [string] $EnrollmentToken,
    [string] $LogPath = (Join-Path $env:ProgramData 'BecettiSecurity\deploy.log'),
    [switch] $SkipEnroll,
    [switch] $Uninstall,
    [switch] $DetectionScript
)

$ErrorActionPreference = 'Stop'
$packageNamePattern = '*BECETTI*'

function Write-Log([string] $Message) {
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Message
    try {
        $directory = Split-Path -Parent $LogPath
        if ($directory -and -not (Test-Path $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
        Add-Content -Path $LogPath -Value $line
    } catch { }
    Write-Output $line
}

function Get-BecettiPackage {
    Get-AppxPackage | Where-Object { $_.Name -like $packageNamePattern } | Select-Object -First 1
}

if ($DetectionScript) {
    $package = Get-BecettiPackage
    if (-not $package) { exit 1 }
    $session = Join-Path $env:LOCALAPPDATA 'BecettiSecurity\agent-session.dat'
    if (Test-Path $session) { Write-Output "BECETTI SECURITY agent installed and enrolled ($($package.Version))"; exit 0 }
    Write-Output "BECETTI SECURITY agent installed ($($package.Version)), not enrolled"
    exit 0
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log 'FAILED: the deployment script must run elevated (SYSTEM or Administrator).'
    exit 10
}

if ($Uninstall) {
    $package = Get-BecettiPackage
    if ($package) {
        Remove-AppxPackage -Package $package.PackageFullName
        Write-Log "Removed $($package.PackageFullName)."
        exit 0
    }
    Write-Log 'Nothing to remove.'
    exit 0
}

# ---- 1. Trust the signing certificate (sideloading) ----
if ($CertificatePath) {
    if (-not (Test-Path $CertificatePath)) { Write-Log "FAILED: certificate not found: $CertificatePath"; exit 11 }
    $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertificatePath)
    foreach ($storeName in 'Root', 'TrustedPeople') {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
        $store.Open('ReadWrite')
        $store.Add($certificate)
        $store.Close()
    }
    Write-Log "Trusted certificate $($certificate.Thumbprint)."
}

# ---- 2. Install the MSIX ----
$downloaded = $null
if (-not $MsixPath -and $MsixUrl) {
    $downloaded = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetFileName(([Uri] $MsixUrl).LocalPath))
    Invoke-WebRequest -Uri $MsixUrl -OutFile $downloaded -UseBasicParsing
    $MsixPath = $downloaded
}
if (-not $MsixPath -or -not (Test-Path $MsixPath)) { Write-Log 'FAILED: -MsixPath or -MsixUrl is required.'; exit 12 }

$existing = Get-BecettiPackage
if ($existing -and $existing.Version -eq (Get-AppxPackageManifest -Package $existing.PackageFullName).Package.Identity.Version) {
    Write-Log "Already installed: $($existing.PackageFullName)."
} else {
    try {
        Add-AppxPackage -Path $MsixPath -ErrorAction Stop
        Write-Log "Installed $MsixPath."
    } catch {
        Write-Log "FAILED: Add-AppxPackage: $($_.Exception.Message)"
        exit 13
    }
}
if ($downloaded) { Remove-Item $downloaded -Force -ErrorAction SilentlyContinue }

# ---- 3. Enroll the machine ----
if ($SkipEnroll) { Write-Log 'Enrollment skipped (-SkipEnroll).'; exit 0 }
if (-not $ServerUrl -or -not $EnrollmentToken) { Write-Log 'FAILED: -ServerUrl and -EnrollmentToken are required to enroll.'; exit 14 }

$package = Get-BecettiPackage
if (-not $package) { Write-Log 'FAILED: the package is not installed after Add-AppxPackage.'; exit 15 }

$exe = Join-Path $package.InstallLocation 'Becetti.Security.App.exe'
if (-not (Test-Path $exe)) { Write-Log "FAILED: $exe was not found in the package."; exit 16 }

$arguments = @('--enroll', $ServerUrl, $EnrollmentToken)
$process = Start-Process -FilePath $exe -ArgumentList $arguments -Wait -PassThru
if ($process.ExitCode -eq 0) {
    Write-Log "Enrolled with $ServerUrl."
    exit 0
}

Write-Log "FAILED: enrollment exited with code $($process.ExitCode)."
exit 17
