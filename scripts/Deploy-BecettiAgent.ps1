<#
.SYNOPSIS
    Silent deployment of the BECETTI SECURITY endpoint agent (MSIX) and enrollment into a tenant.

.DESCRIPTION
    Used by the MSI (as SYSTEM), by Intune (Win32 app), by a GPO startup script, or from an
    elevated shell. It

      1. trusts the signing certificate of the package (sideloading; skipped for Store builds),
      2. installs the MSIX with no UI - for every user of the machine with -Provision
         (Add-AppxProvisionedPackage), otherwise for the current user (Add-AppxPackage),
      3. enrolls the machine with the tenant enrollment token. With -EnrollToolPath the headless
         Becetti.Security.Enroll.exe does it as the account running this script (SYSTEM for the
         MSI) and writes the machine-wide credential; without it, the app itself is started with
         "--enroll <server-url> <token>",
      4. writes a transcript to %ProgramData%\BecettiSecurity\deploy.log.

    Run it in Windows PowerShell 5.1 (powershell.exe): the Appx cmdlets do not exist in
    PowerShell 7. Nothing here is simulated: every step reports the real exit code / error.

.EXAMPLE
    .\Deploy-BecettiAgent.ps1 -MsixPath .\Becetti.Security.msix -CertificatePath .\Becetti.cer `
        -ServerUrl https://api.becetti.example -EnrollmentToken bse_...

.EXAMPLE
    # Machine-wide, the way the MSI calls it (SYSTEM):
    .\Deploy-BecettiAgent.ps1 -MsixPath .\BECETTI-SECURITY.msix -Provision -TrustBundledCertificate `
        -EnrollToolPath .\Becetti.Security.Enroll.exe -ServerUrl https://api.becetti.example -EnrollmentToken bse_...

.EXAMPLE
    # Intune detection script (returns text when the agent is installed and enrolled)
    .\Deploy-BecettiAgent.ps1 -DetectionScript
#>
[CmdletBinding()]
param(
    [string] $MsixPath,
    [string] $MsixUrl,
    [string] $CertificatePath,
    [string] $EnrollToolPath,
    [string] $ServerUrl,
    [string] $EnrollmentToken,
    [string] $LogPath = (Join-Path $env:ProgramData 'BecettiSecurity\deploy.log'),
    [switch] $Provision,
    [switch] $TrustBundledCertificate,
    [switch] $SkipEnroll,
    [switch] $Uninstall,
    [switch] $DetectionScript
)

$ErrorActionPreference = 'Stop'
$packageNamePattern = '*BECETTI*'
$dataDirectory = Join-Path $env:ProgramData 'BecettiSecurity'
$sessionPath = Join-Path $dataDirectory 'agent-session.dat'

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

function Get-BecettiProvisionedPackage {
    Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -like $packageNamePattern } | Select-Object -First 1
}

# The version inside an .msix (its AppxManifest.xml), without installing it.
function Get-MsixVersion([string] $Path) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $Path).Path)
    try {
        $entry = $zip.Entries | Where-Object { $_.FullName -eq 'AppxManifest.xml' } | Select-Object -First 1
        if (-not $entry) { return $null }
        $reader = New-Object System.IO.StreamReader($entry.Open())
        try { [xml]$manifest = $reader.ReadToEnd() } finally { $reader.Dispose() }
        return [string]$manifest.Package.Identity.Version
    } finally {
        $zip.Dispose()
    }
}

if ($DetectionScript) {
    $installed = if ($Provision) { Get-BecettiProvisionedPackage } else { Get-BecettiPackage }
    if (-not $installed) { exit 1 }
    if (Test-Path $sessionPath) { Write-Output 'BECETTI SECURITY agent installed and enrolled'; exit 0 }
    Write-Output 'BECETTI SECURITY agent installed, not enrolled'
    exit 0
}

if ($PSVersionTable.PSEdition -ne 'Desktop') {
    Write-Log 'FAILED: run this in Windows PowerShell 5.1 (powershell.exe); the Appx cmdlets do not exist in PowerShell 7.'
    exit 9
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log 'FAILED: the deployment script must run elevated (SYSTEM or Administrator).'
    exit 10
}

if ($Uninstall) {
    $provisioned = Get-AppxProvisionedPackage
    if ($provisioned) {
        try {
            Remove-AppxProvisionedPackage -Online -PackageName $provisioned.PackageName -AllUsers -ErrorAction Stop | Out-Null
            Write-Log "Removed provisioned package $($provisioned.PackageName)."
        } catch {
            Write-Log "FAILED: Remove-AppxProvisionedPackage: $($_.Exception.Message)"
            exit 20
        }
    }
    $package = Get-BecettiPackage
    if ($package) {
        try {
            Remove-AppxPackage -Package $package.PackageFullName -ErrorAction Stop
            Write-Log "Removed $($package.PackageFullName)."
        } catch {
            Write-Log "FAILED: Remove-AppxPackage: $($_.Exception.Message)"
            exit 21
        }
    }
    foreach ($file in @($sessionPath, (Join-Path $dataDirectory 'device-id.txt'))) {
        if (Test-Path $file) { Remove-Item $file -Force -ErrorAction SilentlyContinue }
    }
    Write-Log 'Uninstalled.'
    exit 0
}

if ($TrustBundledCertificate -and -not $CertificatePath) {
    $bundled = Join-Path $PSScriptRoot 'BecettiTestCert.cer'
    if (Test-Path $bundled) { $CertificatePath = $bundled }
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

$targetVersion = Get-MsixVersion $MsixPath
if ($Provision) {
    # Machine-wide: every user gets the package at their next sign-in.
    $provisioned = Get-BecettiProvisionedPackage
    if ($provisioned -and $targetVersion -and $provisioned.PackageVersion -eq $targetVersion) {
        Write-Log "Already provisioned: $($provisioned.PackageName)."
    } else {
        try {
            Add-AppxProvisionedPackage -Online -PackagePath $MsixPath -SkipLicense -ErrorAction Stop | Out-Null
            Write-Log "Provisioned $MsixPath (version $targetVersion) for every user."
        } catch {
            Write-Log "FAILED: Add-AppxProvisionedPackage: $($_.Exception.Message)"
            exit 13
        }
    }
} else {
    $existing = Get-BecettiPackage
    if ($existing -and $targetVersion -and $existing.Version -eq $targetVersion) {
        Write-Log "Already installed: $($existing.PackageFullName)."
    } else {
        try {
            Add-AppxPackage -Path $MsixPath -ErrorAction Stop
            Write-Log "Installed $MsixPath (version $targetVersion)."
        } catch {
            # 0x80073CFB: the package with this exact version is already there. Not a failure.
            if ($_.Exception.Message -match '0x80073CFB') {
                Write-Log "Already installed: $($existing.PackageFullName)."
            } else {
                Write-Log "FAILED: Add-AppxPackage: $($_.Exception.Message)"
                exit 13
            }
        }
    }
}
if ($downloaded) { Remove-Item $downloaded -Force -ErrorAction SilentlyContinue }

# ---- 3. Enroll the machine ----
if ($SkipEnroll) { Write-Log 'Enrollment skipped (-SkipEnroll).'; exit 0 }
if (-not $ServerUrl -or -not $EnrollmentToken) { Write-Log 'FAILED: -ServerUrl and -EnrollmentToken are required to enroll.'; exit 14 }

if ($EnrollToolPath) {
    if (-not (Test-Path $EnrollToolPath)) { Write-Log "FAILED: enrollment tool not found: $EnrollToolPath"; exit 18 }
    $toolArguments = @('enroll', "`"$ServerUrl`"", "`"$EnrollmentToken`"")
    $tool = Start-Process -FilePath $EnrollToolPath -ArgumentList $toolArguments -Wait -PassThru
    if ($tool.ExitCode -eq 0) {
        Write-Log "Enrolled with $ServerUrl (machine-wide)."
        exit 0
    }
    Write-Log "FAILED: enrollment exited with code $($tool.ExitCode). See $dataDirectory\enroll.log."
    exit 17
}

if ($Provision) {
    Write-Log 'FAILED: -Provision needs -EnrollToolPath: the app is not installed for the account running this script.'
    exit 19
}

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
