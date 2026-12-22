<#
    Remove-McAfee.ps1 - DaMtech
    Removes all McAfee products and reports anything that could not be removed.

    SYNCRO SETTINGS
      File type:        PowerShell
      Run as:           System (or an elevated PowerShell window if run by hand)
      Max run time:     90 minutes
      Script variable:  $ReportOnly (optional, dropdown yes/no). "yes" lists what is
                        installed without removing anything. Unset is treated as "no".

    EXIT CODES
      0 = Clean, or clean once the machine has been rebooted
      1 = One or more items could not be removed (RMM alert raised)
      2 = Script could not run

    The script never reboots the machine.
#>

# --- Relaunch as 64-bit if started by a 32-bit host (otherwise half the registry is hidden) ---
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    if (-not $PSCommandPath) {
        Write-Host 'ERROR: this is 32-bit PowerShell. Open the normal 64-bit PowerShell as administrator and try again.'
        return
    }
    & "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}

if ($env:SyncroModule) { Import-Module $env:SyncroModule -DisableNameChecking -WarningAction SilentlyContinue }

# ============================== CONFIG ==============================

$AlertCategory = 'McAfee Removal'

# McAfee's own consumer removal tool (MCPR). The standard download is an on-screen wizard, so this
# uses the community-hosted copy, pinned to one commit and checked by SHA256 and McAfee signature.
# To self-host, change the URLs. The hashes stay the same if the files are unmodified.
$ToolBase = 'https://raw.githubusercontent.com/andrew-s-taylor/public/e524dacb794966097f5d566de6f97ec76a7633d0/De-Bloat'
# MCPR 10.5 knows about current McAfee (WPS) but its program refuses to run without its own window.
# The 10.4 program still runs silently, so it is used with the 10.5 removal files.
$CleanupTools = @(
    @{ Name = 'MCPR 10.5 removal files'; Url = "$ToolBase/mccleanup.zip";   Sha256 = '231264F76973F7F9A27AD7A3BD9FEDE8451584968511F320E7FF3B5378E231B4' }
    @{ Name = 'MCPR 10.4 program'; Url = "$ToolBase/mcafeeclean.zip"; Sha256 = 'CBFCD1CE6C2CCF6B297CB7C46B916EEAA9165CAB701E4C2F26A381173596256F' }
)
$CleanupModules = 'StopServices,MFSY,PEF,MXD,CSP,Sustainability,MOCP,MFP,APPSTATS,Auth,EMproxy,FWDRIVER,HW,MAS,MAT,MBK,MCPR,McProxy,McSvcHost,VUL,MHN,MNA,MOBK,MPFP,MPFPCU,MPS,SHRED,MPSCU,MQC,MQCCU,MSAD,shrd,MSK,MSKCU,MWL,NMC,Redir,VS,REMEDIATION,MSC,YAP,TRUEKEY,LAM,PCB,Symlink,SafeConnect,MGS,WPS,MSSPlus,WMIRemover,RESIDUE'

$CleanupLog = "$env:windir\Temp\McAfeeRemoval_mccleanup.txt"
$UninstallTimeoutMin = 10
$CleanupTimeoutMin   = 20

# Business products. MCPR must not run while any are present: it deletes the whole McAfee folder.
$EnterprisePattern = 'Trellix|McAfee (Agent|Endpoint|VirusScan Enterprise|AntiSpyware Enterprise|Data Exchange|DLP|Data Loss|Host Intrusion|Application Control|Solidifier|Solidcore|Policy Auditor|Active Response|MVISION|Client Proxy|Drive Encryption|File and Removable|Management of Native|SiteAdvisor Enterprise|Threat Intelligence|Adaptive Threat|Rogue System)'

# Never removed automatically: pulling disk encryption out can leave data unreadable.
$EncryptionPattern = '(McAfee|Trellix) (Drive Encryption|File and Removable|Endpoint Encryption|Management of Native)'

# File-scanning and early-start drivers left behind by the current consumer app. Only their service
# entries are removed. The .sys files stay: deleting mfeelam.sys first could stop Windows booting.
$ConsumerDrivers = 'mfesec', 'mfeelam'

$McAfeeFolders = @(
    "$env:ProgramFiles\McAfee"
    "$env:ProgramFiles\McAfee.com"
    "$env:ProgramFiles\Common Files\McAfee"
    "${env:ProgramFiles(x86)}\McAfee"
    "${env:ProgramFiles(x86)}\McAfee.com"
    "${env:ProgramFiles(x86)}\Common Files\McAfee"
    "$env:ProgramData\McAfee"
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\McAfee"
)

# ============================== HELPERS ==============================

$script:Notes = New-Object System.Collections.Generic.List[string]

function Write-Log { param([string]$Message) Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Message) }
function Add-Note  { param([string]$Message) $script:Notes.Add($Message); Write-Log "NOTE: $Message" }

function Invoke-Process {
    # Runs a process with a timeout. Returns the exit code, or $null on timeout or launch failure.
    param([string]$FilePath, [string]$Arguments, [int]$TimeoutMin, [string]$WorkingDirectory)
    $params = @{ FilePath = $FilePath; PassThru = $true; WindowStyle = 'Hidden'; ErrorAction = 'Stop' }
    if ($Arguments)        { $params.ArgumentList = $Arguments }
    if ($WorkingDirectory) { $params.WorkingDirectory = $WorkingDirectory }
    try {
        $proc = Start-Process @params
        $null = $proc.Handle    # without this, ExitCode is empty in PowerShell 5.1
        if (-not $proc.WaitForExit($TimeoutMin * 60000)) {
            & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null
            Add-Note "Timed out after $TimeoutMin min: $(Split-Path $FilePath -Leaf)"
            return $null
        }
        return $proc.ExitCode
    } catch {
        Add-Note "Could not run $(Split-Path $FilePath -Leaf): $($_.Exception.Message)"
        return $null
    }
}

function Get-McAfeeProduct {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $roots += Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } |
        ForEach-Object { "Registry::$($_.Name)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" }

    foreach ($root in $roots) {
        foreach ($key in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $name = [string]$key.GetValue('DisplayName')
            $publisher = [string]$key.GetValue('Publisher')
            if ($name -notmatch 'McAfee' -and $publisher -notmatch 'McAfee' -and $key.PSChildName -notmatch '^McAfee') { continue }
            # Hidden MSI components count only if they are named; blank stubs are left to MCPR
            if (-not $name) { continue }
            [pscustomobject]@{
                Name        = $name
                Version     = [string]$key.GetValue('DisplayVersion')
                KeyName     = $key.PSChildName
                KeyPath     = $key.PSPath
                Uninstall   = [string]$key.GetValue('UninstallString')
                Quiet       = [string]$key.GetValue('QuietUninstallString')
                IsMsi       = ($key.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$') -and
                              (($key.GetValue('WindowsInstaller') -eq 1) -or ([string]$key.GetValue('UninstallString') -match 'msiexec'))
                Enterprise  = $name -match $EnterprisePattern
                Encryption  = $name -match $EncryptionPattern
            }
        }
    }
}

function Get-McAfeeAppx {
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'McAfee' -or $_.Publisher -match 'McAfee' }
}

function Get-McAfeeProvisionedAppx {
    try { Get-AppxProvisionedPackage -Online -ErrorAction Stop | Where-Object { $_.DisplayName -match 'McAfee' } } catch { }
}

function Get-McAfeeService {
    # Services and drivers, matched on folder or on the file's company name
    $items = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) +
             @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
    foreach ($item in $items) {
        $path = [string]$item.PathName
        if (-not $path) { continue }
        $inFolder = $path -match '\\McAfee(\.com)?\\'
        $file = $path
        if ($path -match '^\s*"([^"]+)"') { $file = $Matches[1] }
        elseif ($path -match '^(.+?\.(exe|sys))') { $file = $Matches[1] }
        $file = $file -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:windir -replace '^system32', "$env:windir\system32"
        $company = ''
        try { $company = [string](Get-Item -LiteralPath $file -ErrorAction Stop).VersionInfo.CompanyName } catch { }
        if (-not $inFolder -and $company -notmatch 'McAfee') { continue }
        $reg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($item.Name)" -ErrorAction SilentlyContinue
        [pscustomobject]@{
            Name          = $item.Name
            DisplayName   = $item.DisplayName
            IsDriver      = $path -match '\.sys'
            InFolder      = $inFolder
            State         = $item.State
            PendingDelete = ($null -eq $reg) -or ($reg.DeleteFlag -eq 1)
        }
    }
}

function Get-PendingDeletePath {
    # Files and folders Windows will delete at next boot
    $value = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations
    @($value | Where-Object { $_ -match 'McAfee' } | ForEach-Object { $_ -replace '^[!*\d]*\\\?\?\\', '' })
}

function Get-McAfeeRegistration {
    # What Windows Security Center (and so most RMM and security tools) believes is installed
    foreach ($class in 'AntiVirusProduct', 'FirewallProduct', 'AntiSpywareProduct') {
        Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $class -ErrorAction SilentlyContinue |
            Where-Object { $_.displayName -match 'McAfee' }
    }
}

function Get-Snapshot {
    [pscustomobject]@{
        Products    = @(Get-McAfeeProduct)
        Appx        = @(Get-McAfeeAppx)
        Provisioned = @(Get-McAfeeProvisionedAppx)
        Services    = @(Get-McAfeeService)
        Folders     = @($McAfeeFolders | Where-Object { $_ -notmatch '^\\' -and (Test-Path -LiteralPath $_) })
        Pending     = @(Get-PendingDeletePath)
        Registered  = @(Get-McAfeeRegistration)
    }
}

function Test-ToolNeeded {
    # The McAfee tool takes 20+ minutes, so skip it when only drivers, folders or records are left
    param($Snapshot)
    [bool](@($Snapshot.Products | Where-Object { -not $_.Enterprise }).Count -or
           @($Snapshot.Services | Where-Object { -not $_.PendingDelete -and $_.Name -notin $ConsumerDrivers }).Count)
}

# ============================== REMOVAL STEPS ==============================

function Uninstall-McAfeeProduct {
    param($Product)

    if ($Product.Encryption) {
        Add-Note "$($Product.Name): skipped on purpose. Decrypt the drive or data first, then remove by hand."
        return
    }

    if ($Product.Name -match '(McAfee|Trellix) Agent') {
        if (@((Get-Snapshot).Products | Where-Object { $_.Encryption }).Count) {
            Add-Note "$($Product.Name): kept, because McAfee encryption is installed and depends on it."
            return
        }
        $frm = @("${env:ProgramFiles}\McAfee\Agent\x86\FrmInst.exe", "${env:ProgramFiles}\McAfee\Agent\FrmInst.exe",
                 "${env:ProgramFiles(x86)}\McAfee\Common Framework\FrmInst.exe") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($frm) {
            Write-Log "Uninstalling $($Product.Name) (FrmInst)"
            $code = Invoke-Process $frm '/forceuninstall /silent' $UninstallTimeoutMin
            Write-Log "  Exit code: $code"
            return
        }
    }

    if ($Product.IsMsi) {
        Write-Log "Uninstalling $($Product.Name) (MSI)"
        $code = Invoke-Process "$env:windir\System32\msiexec.exe" "/x $($Product.KeyName) /qn /norestart REBOOT=ReallySuppress" $UninstallTimeoutMin
        Write-Log "  Exit code: $code"
        if ($null -ne $code -and $code -notin 0, 1605, 1614, 1641, 3010) {
            $hint = ''
            if ($Product.Enterprise) { $hint = ' It may be password protected or managed by ePO/Trellix.' }
            Add-Note "$($Product.Name): MSI uninstall returned $code.$hint"
        }
        return
    }

    # Only run EXE uninstallers known to be silent. Anything else would open a window nobody can see.
    $command = $null
    if ($Product.Quiet) { $command = $Product.Quiet }
    elseif ($Product.Name -match 'WebAdvisor|SiteAdvisor' -and $Product.Uninstall) {
        $command = $Product.Uninstall
        if ($command -notmatch '\s/s\b') { $command = "$command /s" }
    }
    if (-not $command) {
        Write-Log "$($Product.Name): no silent uninstaller, leaving it to the McAfee removal tool"
        return
    }

    if     ($command -match '^\s*"([^"]+)"\s*(.*)$')     { $exe = $Matches[1]; $arguments = $Matches[2] }
    elseif ($command -match '^\s*(.+?\.exe)\s*(.*)$')    { $exe = $Matches[1]; $arguments = $Matches[2] }
    else { Add-Note "$($Product.Name): could not read its uninstall command"; return }

    Write-Log "Uninstalling $($Product.Name) (EXE)"
    $code = Invoke-Process $exe $arguments $UninstallTimeoutMin
    Write-Log "  Exit code: $code"
    Start-Sleep -Seconds 15    # these uninstallers often hand over to a second process
}

function Remove-McAfeeAppx {
    # Provisioned copies first, so new user profiles do not get it back
    foreach ($package in @(Get-McAfeeProvisionedAppx)) {
        Write-Log "Removing provisioned app $($package.DisplayName)"
        try { Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop | Out-Null }
        catch { Add-Note "Provisioned app $($package.DisplayName): $($_.Exception.Message)" }
    }
    foreach ($package in @(Get-McAfeeAppx)) {
        Write-Log "Removing Store app $($package.Name)"
        try { Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop }
        catch { Add-Note "Store app $($package.Name): $($_.Exception.Message)" }
    }
}

function Get-CleanupTool {
    # Downloads, checks and extracts one MCPR package. Returns its folder, or $null.
    param($Tool, [string]$WorkRoot)

    $zip = Join-Path $WorkRoot "$($Tool.Sha256.Substring(0,8)).zip"
    $dir = Join-Path $WorkRoot $Tool.Sha256.Substring(0,8)
    Write-Log "Downloading $($Tool.Name)"
    try {
        Invoke-WebRequest -Uri $Tool.Url -OutFile $zip -UseBasicParsing -ErrorAction Stop
        if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $Tool.Sha256) { throw 'file hash does not match' }
        Expand-Archive -Path $zip -DestinationPath $dir -Force -ErrorAction Stop
    } catch {
        Add-Note "$($Tool.Name): not used. $($_.Exception.Message)"
        return $null
    }
    return $dir
}

function Invoke-Cleanup {
    # Returns $true if McAfee's removal tool ran
    param([string]$WorkRoot)

    $dir = Get-CleanupTool $CleanupTools[0] $WorkRoot
    $old = Get-CleanupTool $CleanupTools[1] $WorkRoot
    if (-not $dir -or -not $old) { return $false }

    $exe = Join-Path $dir 'mccleanup.exe'
    Copy-Item -LiteralPath (Join-Path $old 'mccleanup.exe') -Destination $exe -Force -ErrorAction Stop
    $signature = Get-AuthenticodeSignature $exe
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O="?McAfee, (LLC|Inc)') {
        Add-Note "McAfee removal tool: signature check failed ($($signature.Status)), so it was not run"
        return $false
    }

    # A second pass often clears what the first one could not
    $code = $null
    foreach ($pass in 1, 2) {
        Write-Log "Running McAfee removal tool, pass $pass. This can take several minutes."
        $code = Invoke-Process $exe "-p $CleanupModules -v -s" $CleanupTimeoutMin $dir
        Write-Log "  Exit code: $code"
        Start-Sleep -Seconds 20
        if ($null -eq $code -or $code -eq 0) { break }
    }

    $log = Join-Path $dir 'mccleanup.txt'
    if (Test-Path -LiteralPath $log) {
        Copy-Item -LiteralPath $log -Destination $CleanupLog -Force -ErrorAction SilentlyContinue
        Write-Log "  Tool log saved to $CleanupLog"
    }
    if ($null -ne $code -and $code -ne 0) { Add-Note "McAfee removal tool finished with code $code. See $CleanupLog" }
    return ($null -ne $code)
}

function Remove-McAfeeLeftover {
    # Tidies up after MCPR. Only the two known consumer drivers are removed. Any others are
    # reported instead, because deleting a network driver can take the machine offline.
    foreach ($service in @(Get-McAfeeService | Where-Object { $_.InFolder -and -not $_.IsDriver -and -not $_.PendingDelete })) {
        Write-Log "Removing leftover service $($service.Name)"
        & sc.exe stop $service.Name 2>&1 | Out-Null
        & sc.exe delete $service.Name 2>&1 | Out-Null
    }

    foreach ($driver in @(Get-McAfeeService | Where-Object { $_.Name -in $ConsumerDrivers -and -not $_.PendingDelete })) {
        Write-Log "Removing driver entry $($driver.Name)"
        & sc.exe delete $driver.Name 2>&1 | Out-Null
        if ($LASTEXITCODE -notin 0, 1072) { Add-Note "Driver $($driver.Name): delete returned $LASTEXITCODE" }
    }

    foreach ($entry in @(Get-McAfeeRegistration)) {
        Write-Log "Removing Security Center record $($entry.displayName)"
        try { $entry | Remove-CimInstance -ErrorAction Stop }
        catch { Add-Note "Security Center record: $($_.Exception.Message)" }
    }

    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskPath -match '^\\McAfee' -or $_.TaskName -match '^McAfee' } |
        ForEach-Object {
            Write-Log "Removing scheduled task $($_.TaskPath)$($_.TaskName)"
            $_ | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
        }

    foreach ($folder in $McAfeeFolders) {
        if ($folder -match '^\\' -or -not (Test-Path -LiteralPath $folder)) { continue }
        Write-Log "Removing folder $folder"
        & cmd.exe /c rd /s /q "$folder" 2>&1 | Out-Null
    }

    # Clear an Add/Remove Programs entry only when the uninstaller it points to no longer exists
    foreach ($product in @(Get-McAfeeProduct | Where-Object { -not $_.Enterprise -and -not $_.IsMsi })) {
        $target = $null
        if     ($product.Uninstall -match '^\s*"([^"]+)"')   { $target = $Matches[1] }
        elseif ($product.Uninstall -match '^\s*(.+?\.exe)')  { $target = $Matches[1] }
        if ($target -match '\\McAfee' -and -not (Test-Path -LiteralPath $target)) {
            Write-Log "Removing orphaned entry $($product.Name)"
            Remove-Item -LiteralPath $product.KeyPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# ============================== REPORTING ==============================

function Get-Result {
    # Sorts what is left into "needs a reboot" and "not removed"
    param($After)
    $failed = @(); $reboot = @()

    foreach ($p in $After.Products)    { $failed += "Product: $($p.Name) $($p.Version)".Trim() }
    foreach ($a in $After.Appx)        { $failed += "Store app: $($a.Name)" }
    foreach ($a in $After.Provisioned) { $failed += "Provisioned app: $($a.DisplayName)" }
    foreach ($s in $After.Services) {
        $type = 'Service'; if ($s.IsDriver) { $type = 'Driver' }
        $line = "${type}: $($s.Name) ($($s.State))"
        if ($s.PendingDelete) { $reboot += $line } else { $failed += $line }
    }
    if (@($After.Registered).Count) { $failed += 'Security Center record: McAfee (other tools may still report it)' }
    foreach ($f in $After.Folders) {
        $isPending = @($After.Pending | Where-Object { $_ -eq $f -or $_.StartsWith("$f\", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
        if ($isPending) { $reboot += "Folder: $f" } else { $failed += "Folder: $f" }
    }
    [pscustomobject]@{ Failed = @($failed | Select-Object -Unique); Reboot = @($reboot | Select-Object -Unique) }
}

function Get-AntivirusStatus {
    $names = @()
    try {
        $names = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
            Where-Object { $_.displayName -notmatch 'McAfee' -and (([int]$_.productState -band 0x1000) -ne 0) } |
            Select-Object -ExpandProperty displayName -Unique)
    } catch { }
    if (-not $names) {
        try { if ((Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled) { $names = @('Windows Defender') } } catch { }
    }
    if ($names) { return ($names -join ', ') }
    return 'NONE DETECTED. Reboot, then check Defender or ESET has taken over.'
}

function Write-Section {
    param([string]$Title, [string[]]$Lines)
    Write-Host ''
    Write-Host "$Title ($(@($Lines).Count))"
    if (@($Lines).Count) { $Lines | ForEach-Object { Write-Host "  - $_" } } else { Write-Host '  None' }
}

# ============================== MAIN ==============================

function Invoke-Main {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Host 'ERROR: run this as administrator (or as System in Syncro).'; return 2 }

    Write-Log "Scanning $env:COMPUTERNAME for McAfee"
    $before = Get-Snapshot
    $found = @($before.Products | ForEach-Object { "$($_.Name) $($_.Version)".Trim() }) +
             @($before.Appx | ForEach-Object { "$($_.Name) (Store app)" }) +
             @($before.Provisioned | ForEach-Object { "$($_.DisplayName) (provisioned app)" })
    $found = @($found | Select-Object -Unique)
    $traces = $before.Services.Count + $before.Folders.Count + $before.Registered.Count

    Write-Section 'FOUND' $found
    if ($traces) { Write-Host "  Plus $($before.Services.Count) services/drivers, $($before.Folders.Count) folders and $($before.Registered.Count) Security Center records" }

    if (-not $found.Count -and -not $traces) {
        Write-Host ''
        Write-Host 'RESULT: No McAfee products found.'
        if ($env:SyncroModule) { Close-Rmm-Alert -Category $AlertCategory -CloseAlertTicket 'false' | Out-Null }
        return 0
    }
    if ($ReportOnly -match '^(yes|true|1)$') {
        Write-Section 'SERVICES AND DRIVERS' @($before.Services | ForEach-Object { "$($_.Name) ($($_.State))" })
        Write-Section 'FOLDERS' $before.Folders
        Write-Host ''
        Write-Host 'RESULT: Report only. Nothing was removed.'
        return 0
    }
    Write-Host ''

    # 1. Built-in uninstallers. The McAfee Agent goes last because other business products rely on it.
    foreach ($product in @($before.Products | Sort-Object { $_.Name -match '(McAfee|Trellix) Agent' })) { Uninstall-McAfeeProduct $product }

    # 2. Store apps
    Remove-McAfeeAppx

    # 3. McAfee's removal tool, only when no business product is left
    $now = Get-Snapshot
    if (@($now.Products | Where-Object { $_.Enterprise }).Count) {
        Add-Note 'A McAfee business product is still installed, so the consumer removal tool was not run.'
    } else {
        $toolRan = $false
        if (Test-ToolNeeded $now) {
            # Locked-down working folder, so a standard user cannot swap files that run as System
            $work = Join-Path "$env:windir\Temp" ('McAfeeRemoval_' + [guid]::NewGuid().ToString('N'))
            New-Item -Path $work -ItemType Directory -Force -ErrorAction Stop | Out-Null
            & icacls.exe $work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Could not secure the working folder.' }
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                $toolRan = Invoke-Cleanup $work
            } finally {
                Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        # If the tool could not run, only tidy up when no product is still installed
        if ($toolRan -or -not @((Get-Snapshot).Products).Count) { Remove-McAfeeLeftover }
    }

    # 4. Check what is actually left, rather than trusting exit codes
    Write-Log 'Verifying'
    $after = Get-Snapshot
    $result = Get-Result $after
    $left = @($after.Products | ForEach-Object { "$($_.Name) $($_.Version)".Trim() }) +
            @($after.Appx | ForEach-Object { "$($_.Name) (Store app)" }) +
            @($after.Provisioned | ForEach-Object { "$($_.DisplayName) (provisioned app)" })
    $removed = @($found | Where-Object { $_ -notin $left })
    $antivirus = Get-AntivirusStatus

    Write-Host ''
    Write-Host '==================== McAFEE REMOVAL REPORT ===================='
    Write-Section 'REMOVED' $removed
    Write-Section 'WILL GO AT NEXT REBOOT' $result.Reboot
    Write-Section 'NOT REMOVED' $result.Failed
    Write-Section 'NOTES' $script:Notes.ToArray()
    Write-Host ''
    Write-Host "Active antivirus: $antivirus"

    if ($result.Failed.Count) {
        Write-Host "RESULT: $($result.Failed.Count) item(s) could not be removed. Reboot and run again before removing by hand."
        $body = "McAfee could not be fully removed from $env:COMPUTERNAME.`n`nNOT REMOVED:`n- " + ($result.Failed -join "`n- ")
        if ($result.Reboot.Count)  { $body += "`n`nWILL GO AT NEXT REBOOT:`n- " + ($result.Reboot -join "`n- ") }
        if ($script:Notes.Count)   { $body += "`n`nNOTES:`n- " + ($script:Notes -join "`n- ") }
        $body += "`n`nActive antivirus: $antivirus`n`nNext step: reboot and run the script again."
        if ($env:SyncroModule) {
            Rmm-Alert -Category $AlertCategory -Body $body | Out-Null
            Log-Activity -Message "McAfee removal incomplete: $($result.Failed.Count) item(s) left" -EventName 'McAfee Removal' | Out-Null
        }
        return 1
    }

    $summary = 'McAfee removed'
    if ($result.Reboot.Count) { $summary += ', reboot needed to finish' }
    Write-Host "RESULT: $summary."
    if ($env:SyncroModule) {
        Close-Rmm-Alert -Category $AlertCategory -CloseAlertTicket 'false' | Out-Null
        Log-Activity -Message $summary -EventName 'McAfee Removal' | Out-Null
    }
    return 0
}

try {
    $exitCode = @(Invoke-Main)[-1]
} catch {
    Write-Host "ERROR: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    if ($env:SyncroModule) {
        Rmm-Alert -Category $AlertCategory -Body "McAfee removal script failed on ${env:COMPUTERNAME}: $($_.Exception.Message)" | Out-Null
    }
    $exitCode = 2
}
# Pasted into a console with irm | iex, "exit" would close the window and lose the report
if ($PSCommandPath -or $env:SyncroModule) { exit $exitCode }
$global:LASTEXITCODE = $exitCode
