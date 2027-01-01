# What a Sentinel-RT check-up reads from this computer.
#
# This script only reads. It changes no setting, contacts no other computer and
# prints one line of JSON for each part that it reads. To see what it collects,
# run it yourself:
#
#   powershell -NoProfile -ExecutionPolicy RemoteSigned -File collect.ps1
#
# It never reads passwords, keys, the contents of documents, or the command
# lines of running programs, because those can hold secrets. Two Windows tools
# can only answer through a file, so their answers pass through your temporary
# folder and are deleted at once: auditpol /backup and secedit /export.
#
# A part that can't be read says so with a "problem", so that its checks are
# reported as not done instead of passed.

param([string]$Skip) # Parts to leave out, separated by commas

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$facts = @{}
$skipped = @("$Skip" -split ',')

# In plain ASCII, so that no character set can change it.
function Send($line) {
    $json = ConvertTo-Json $line -Depth 8 -Compress
    [regex]::Replace($json, '[^\x20-\x7e]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}
function Read-Part($part, $read, $list) {
    if ($skipped -contains $part) { return }
    Send @{ start = $part }
    try {
        $value = if ($list) { , @(& $read) } else { & $read }
        $script:facts[$part] = $value
        Send ([ordered]@{ part = $part; value = $value })
    } catch {
        Send ([ordered]@{ part = $part; problem = ("$_" -replace '\s+', ' ').Trim() })
    }
}
function Read-One($part, $read) { Read-Part $part $read $false }
function Read-List($part, $read) { Read-Part $part $read $true }
# A plain text. Windows PowerShell hangs pages of details on some texts, and
# writing those out as JSON would take hours.
function Text($value) { if ($null -eq $value) { $null } else { "$value" } }
# Windows says 1601 for never.
function Moment($date) { if ($date -and $date.Year -gt 1601) { $date.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null } }
function Day($date) { if ($date -is [datetime]) { $date.ToString('yyyy-MM-dd') } else { $null } }
function Get-Value($path, $name) {
    $key = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
    if ($null -ne $key -and $null -ne $key.$name) { $key.$name } else { $null }
}

# Whether there is certainly nothing at a path. Test-Path says so too when it may not look.
function Test-Missing($path) {
    try { $null = Get-Item -LiteralPath $path -Force -ErrorAction Stop; $false }
    catch [Management.Automation.ItemNotFoundException], [Management.Automation.DriveNotFoundException] { $true }
    catch { $false }
}

# A file or folder, and every folder above it. One backslash where somebody wrote two.
function Get-Folders($path) {
    $path = "$path".Trim() -replace '(?<=.)\\{2,}', '\'
    while ($path) {
        $path = $path.TrimEnd('\', '/')
        if ($path) { $path }
        # Not Split-Path, which refuses some paths.
        $path = try { [IO.Path]::GetDirectoryName($path) } catch { $null }
    }
}

# The program in a command such as: "C:\Some App\app.exe" -flag
function Get-Program($command) {
    $program = Get-FirstWord $command
    if (-not $program -or $program.Contains('\')) { return $program }
    # Called by its name only. Windows looks in its own folders first.
    foreach ($folder in "$env:SystemRoot\System32", $env:SystemRoot) {
        foreach ($name in $program, "$program.exe") {
            if (Test-Path -LiteralPath "$folder\$name" -PathType Leaf) { return "$folder\$name" }
        }
    }
    $program
}
function Get-FirstWord($command) {
    if (-not $command) { return $null }
    $command = [Environment]::ExpandEnvironmentVariables("$command".Trim())
    $command = $command -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^system32\\', "$env:SystemRoot\System32\"
    if ($command -match '^"([^"]+)"') { return $Matches[1] }
    if ($command -match '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|js|scr))(\s|$)') { return $Matches[1] }
    ($command -split '\s')[0]
}

# ---- The machine

Read-One 'run' {
    $groups = whoami /groups /fo csv /nh
    [ordered]@{
        at            = Moment (Get-Date)
        user          = "$env:USERDOMAIN\$env:USERNAME"
        # The label that Windows gives to programs run as administrator.
        administrator = [bool]($groups | Where-Object { $_ -match 'S-1-16-(12288|16384)' })
        language_mode = Text $ExecutionContext.SessionState.LanguageMode
    }
}
Read-One 'machine' {
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem
    $cpu = @(Get-CimInstance Win32_Processor)
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [ordered]@{
        name         = Text $computer.Name
        domain       = Text $computer.Domain
        in_domain    = [bool]$computer.PartOfDomain
        in_entra     = [bool](Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -ErrorAction SilentlyContinue)
        product_type = [int]$os.ProductType # 1 PC, 2 domain controller, 3 server
        os           = Text $os.Caption
        edition      = Text $version.EditionID
        release      = Text $version.DisplayVersion
        build        = [int]$os.BuildNumber
        revision     = [int]$version.UBR
        architecture = Text $os.OSArchitecture
        language     = Text (Get-Culture).Name
        time_zone    = Text (Get-CimInstance Win32_TimeZone).StandardName
        installed_at = Moment $os.InstallDate
        started_at   = Moment $os.LastBootUpTime
        manufacturer = Text $computer.Manufacturer
        model        = Text $computer.Model
        cpu          = Text $cpu[0].Name
        cores        = [int]$computer.NumberOfLogicalProcessors
        memory_mb    = [int]($os.TotalVisibleMemorySize / 1024)
        memory_free_mb = [int]($os.FreePhysicalMemory / 1024)
    }
}
Read-List 'volumes' {
    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        [ordered]@{
            letter  = Text $_.DeviceID
            size_mb = [int]($_.Size / 1MB)
            free_mb = [int]($_.FreeSpace / 1MB)
            format  = Text $_.FileSystem
        }
    }
}
Read-List 'encryption' { # BitLocker: protection is 0 off, 1 on, 2 unknown
    Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftVolumeEncryption Win32_EncryptableVolume |
        Where-Object DriveLetter | ForEach-Object {
            [ordered]@{ letter = Text $_.DriveLetter; protection = [int]$_.ProtectionStatus }
        }
}
Read-List 'adapters' {
    Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | ForEach-Object {
        [ordered]@{
            name      = Text $_.Description
            addresses = @($_.IPAddress)
            gateways  = @($_.DefaultIPGateway | Where-Object { $_ })
            dns       = @($_.DNSServerSearchOrder | Where-Object { $_ })
            dhcp      = [bool]$_.DHCPEnabled
            index     = [int]$_.Index
            netbios   = $_.TcpipNetbiosOptions # 0 from DHCP, 1 on, 2 off
        }
    }
}
Read-List 'networks' { # Which firewall profile each network uses
    Get-NetConnectionProfile | ForEach-Object { [ordered]@{ name = Text $_.Name; profile = Text $_.NetworkCategory } }
}
Read-List 'features' { # Parts of Windows that are turned on, such as roles of a server
    Get-CimInstance Win32_OptionalFeature -Filter 'InstallState=1' | ForEach-Object { Text $_.Name }
}
Read-List 'software' {
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | ForEach-Object {
        Get-ItemProperty $_ -ErrorAction SilentlyContinue
    } | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } | ForEach-Object {
        [ordered]@{ name = Text $_.DisplayName; version = Text $_.DisplayVersion; publisher = Text $_.Publisher; installed = Text $_.InstallDate }
    }
}

# ---- What other computers can reach

$processes = @{}
Read-One 'processes' {
    Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath | ForEach-Object {
        $processes[[int]$_.ProcessId] = $_
    }
    $processes.Count
}
Read-List 'ports' {
    function Port($protocol, $connection) {
        $process = $processes[[int]$connection.OwningProcess]
        [ordered]@{
            protocol = $protocol
            address  = Text $connection.LocalAddress
            port     = [int]$connection.LocalPort
            pid      = [int]$connection.OwningProcess
            process  = Text $process.Name
            program  = Text $process.ExecutablePath
        }
    }
    Get-NetTCPConnection -State Listen | ForEach-Object { Port 'tcp' $_ }
    Get-NetUDPEndpoint | ForEach-Object { Port 'udp' $_ }
}
Read-List 'firewall_profiles' {
    Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        [ordered]@{
            name        = Text $_.Name
            enabled     = "$($_.Enabled)" -eq 'True'
            inbound     = Text $_.DefaultInboundAction
            outbound    = Text $_.DefaultOutboundAction
            log_blocked = "$($_.LogBlocked)" -eq 'True'
        }
    }
}
Read-List 'firewall_rules' { # Inbound rules in force, including those from group policy
    try {
        $ports = @{}; $addresses = @{}; $programs = @{}; $services = @{}
        Get-NetFirewallPortFilter -PolicyStore ActiveStore | ForEach-Object { $ports[$_.InstanceID] = $_ }
        Get-NetFirewallAddressFilter -PolicyStore ActiveStore | ForEach-Object { $addresses[$_.InstanceID] = $_ }
        Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | ForEach-Object { $programs[$_.InstanceID] = $_ }
        Get-NetFirewallServiceFilter -PolicyStore ActiveStore | ForEach-Object { $services[$_.InstanceID] = $_ }
        $marked = @($ports.Values | Where-Object { "$($_.DynamicTransport)" -eq 'Any' }).Count -gt 0
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True | ForEach-Object {
            $id = $_.InstanceID
            # Rules for devices connected by Wi-Fi Direct, such as a wireless screen. No network gets in by them.
            if ($marked -and $ports[$id] -and "$($ports[$id].DynamicTransport)" -ne 'Any') { return }
            # Rules of an app name the app in one of three ways, depending on the version.
            $app = @($programs[$id].Package, $programs[$id].PackageFamilyName, $_.PackageFamilyName | Where-Object { $_ })[0]
            if (-not $app -and $_.Name -match '^(.+_[a-z0-9]{13})-(In|Out)-') { $app = $Matches[1] }
            [ordered]@{
                id       = Text $_.Name
                name     = Text $_.DisplayName
                allow    = "$($_.Action)" -eq 'Allow'
                profiles = Text $_.Profile
                source   = Text $_.PolicyStoreSourceType
                protocol = Text $ports[$id].Protocol
                ports    = @($ports[$id].LocalPort | ForEach-Object { "$_" })
                from     = @($addresses[$id].RemoteAddress | ForEach-Object { "$_" })
                program  = Text $programs[$id].Program
                package  = Text $app
                service  = Text $services[$id].Service
            }
        }
    } catch {
        # Without administrator rights, this older way still answers. It leaves out group policy.
        $numbers = @{ 1 = 'ICMPv4'; 6 = 'TCP'; 17 = 'UDP'; 58 = 'ICMPv6'; 256 = 'Any' }
        (New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object { $_.Enabled -and $_.Direction -eq 1 } | ForEach-Object {
            $protocol = [int]$_.Protocol
            $profiles = [int]$_.Profiles
            # It doesn't say that some rules are for one app. Those look like rules for everything.
            $app = $_.LocalAppPackageId
            if (-not $app -and -not $_.ApplicationName -and -not $_.serviceName -and "$($_.LocalPorts)" -in '', '*') { $app = '?' }
            [ordered]@{
                id       = $null
                name     = Text $_.Name
                allow    = [int]$_.Action -eq 1
                profiles = if ($profiles -ge 7) { 'Any' } else { @(if ($profiles -band 1) { 'Domain' }; if ($profiles -band 2) { 'Private' }; if ($profiles -band 4) { 'Public' }) -join ', ' }
                source   = 'Local'
                protocol = if ($numbers[$protocol]) { $numbers[$protocol] } else { "$protocol" }
                ports    = @("$(if ($_.LocalPorts) { $_.LocalPorts } else { 'Any' })" -replace '\*', 'Any' -split ',')
                from     = @("$($_.RemoteAddresses)" -replace '\*', 'Any' -split ',')
                program  = if ($_.ApplicationName) { Text $_.ApplicationName } else { 'Any' }
                package  = Text $app
                service  = if ($_.serviceName) { Text $_.serviceName } else { 'Any' }
            }
        }
    }
}
Read-List 'shares' {
    Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object {
        $share = $_
        [ordered]@{
            name   = Text $share.Name
            path   = Text $share.Path
            sddl   = Text $share.SecurityDescriptor
            access = @(Get-SmbShareAccess -Name $share.Name | ForEach-Object {
                [ordered]@{ account = Text $_.AccountName; kind = Text $_.AccessControlType; right = Text $_.AccessRight }
            })
        }
    }
}
Read-One 'smb_server' {
    $smb = Get-SmbServerConfiguration
    [ordered]@{
        smb1             = [bool]$smb.EnableSMB1Protocol
        signing_required = [bool]$smb.RequireSecuritySignature
        encrypt          = [bool]$smb.EncryptData
        smb1_audit       = [bool]$smb.AuditSmb1Access
    }
}
Read-One 'smb_client' {
    $smb = Get-SmbClientConfiguration
    [ordered]@{
        signing_required = [bool]$smb.RequireSecuritySignature
        guest_allowed    = [bool]$smb.EnableInsecureGuestLogons
    }
}
Read-List 'hosts_file' {
    Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
        ForEach-Object { ($_ -split '#')[0].Trim() } | Where-Object { $_ } | Select-Object -First 100
}

# ---- Settings in the registry

Read-One 'registry' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdp_policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $powershell = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $winrm = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'
    $winrm_policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $update = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $secure_boot = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
    $found = [ordered]@{}
    @(
        @('lm_compatibility', $lsa, 'LmCompatibilityLevel'),
        @('lsa_protection', $lsa, 'RunAsPPL'),
        @('blank_password_limit', $lsa, 'LimitBlankPasswordUse'),
        @('restrict_anonymous', $lsa, 'RestrictAnonymous'),
        @('restrict_anonymous_sam', $lsa, 'RestrictAnonymousSAM'),
        @('everyone_includes_anonymous', $lsa, 'EveryoneIncludesAnonymous'),
        @('lsa_security_packages', $lsa, 'Security Packages'),
        @('lsa_authentication_packages', $lsa, 'Authentication Packages'),
        @('lsa_notification_packages', $lsa, 'Notification Packages'),
        @('wdigest', 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential'),
        @('uac', $uac, 'EnableLUA'),
        @('uac_admin_prompt', $uac, 'ConsentPromptBehaviorAdmin'),
        @('uac_secure_desktop', $uac, 'PromptOnSecureDesktop'),
        @('uac_remote_local_accounts', $uac, 'LocalAccountTokenFilterPolicy'),
        @('screen_lock_seconds', $uac, 'InactivityTimeoutSecs'),
        @('process_command_line', "$uac\Audit", 'ProcessCreationIncludeCmdLine_Enabled'),
        @('rdp_denied', $rdp, 'fDenyTSConnections'),
        @('rdp_denied_policy', $rdp_policy, 'fDenyTSConnections'),
        @('rdp_nla', "$rdp\WinStations\RDP-Tcp", 'UserAuthentication'),
        @('rdp_nla_policy', $rdp_policy, 'UserAuthentication'),
        @('rdp_port', "$rdp\WinStations\RDP-Tcp", 'PortNumber'),
        @('rdp_session_host', $rdp, 'TSAppCompat'),
        @('rdp_idle_limit', $rdp_policy, 'MaxIdleTime'),
        @('rdp_disconnected_limit', $rdp_policy, 'MaxDisconnectionTime'),
        @('rdp_no_drives', $rdp_policy, 'fDisableCdm'),
        @('rdp_no_clipboard', $rdp_policy, 'fDisableClip'),
        @('script_block_logging', "$powershell\ScriptBlockLogging", 'EnableScriptBlockLogging'),
        @('powershell_2', 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine', 'PowerShellVersion'),
        @('llmnr', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast'),
        @('always_elevated_machine', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated'),
        @('always_elevated_user', 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated'),
        @('winrm_basic', "$winrm\Service", 'auth_basic'),
        @('winrm_basic_policy', "$winrm_policy\Service", 'AllowBasic'),
        @('winrm_unencrypted', "$winrm\Service", 'allow_unencrypted'),
        @('winrm_unencrypted_policy', "$winrm_policy\Service", 'AllowUnencryptedTraffic'),
        @('autorun', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun'),
        @('driver_blocklist', 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config', 'VulnerableDriverBlocklistEnable'),
        @('secure_boot', "$secure_boot\State", 'UEFISecureBootEnabled'),
        @('secure_boot_2023', "$secure_boot\Servicing", 'UEFICA2023Status'),
        @('auto_logon', $winlogon, 'AutoAdminLogon'),
        @('logon_shell', $winlogon, 'Shell'),
        @('logon_userinit', $winlogon, 'Userinit'),
        @('appinit_dlls', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'AppInit_DLLs'),
        @('appinit_on', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'LoadAppInit_DLLs'),
        @('update_server', $update, 'WUServer'),
        @('update_server_used', "$update\AU", 'UseWUServer'),
        @('update_automatic_off', "$update\AU", 'NoAutoUpdate'),
        @('laps_policy', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'BackupDirectory'),
        @('laps_intune', 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'BackupDirectory'),
        @('laps_local', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config', 'BackupDirectory'),
        @('laps_old', 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd', 'AdmPwdEnabled')
    ) | ForEach-Object {
        $key, $path, $name = $_
        $value = Get-Value $path $name
        if ($value -is [array]) { $value = ($value | Where-Object { $_ }) -join ';' }
        $found[$key] = [ordered]@{ path = $path; name = $name; value = $value }
    }
    $found
}
Read-List 'tls' { # Old versions of TLS. Nothing set here means the Windows default.
    foreach ($version in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
        foreach ($side in 'Server', 'Client') {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$version\$side"
            [ordered]@{
                version = $version; side = $side
                enabled = Get-Value $path 'Enabled'
                disabled_by_default = Get-Value $path 'DisabledByDefault'
            }
        }
    }
}
Read-One 'auto_logon_password' { # Only whether one is stored, never the password
    $null -ne (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').PSObject.Properties['DefaultPassword']
}
Read-List 'setup_files_with_passwords' { # Only their names
    "$env:SystemDrive\unattend.xml", "$env:SystemRoot\Panther\unattend.xml", "$env:SystemRoot\Panther\Unattend\unattend.xml",
    "$env:SystemRoot\System32\Sysprep\unattend.xml", "$env:SystemRoot\System32\Sysprep\Panther\unattend.xml" |
        Where-Object { Test-Path -LiteralPath $_ } | Where-Object {
            $text = Get-Content -LiteralPath $_ -Raw -ErrorAction SilentlyContinue
            $text -match '<(Administrator|AutoLogon)?Password>' -and $text -notmatch 'SENSITIVE\*DATA\*DELETED'
        }
}
Read-One 'credential_guard' { # 1 in services: Credential Guard, 2: memory integrity
    $guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard
    [ordered]@{ virtualization = [int]$guard.VirtualizationBasedSecurityStatus; services = @($guard.SecurityServicesRunning | ForEach-Object { [int]$_ }) }
}
Read-One 'defender' {
    $status = Get-MpComputerStatus
    $set = Get-MpPreference
    [ordered]@{
        mode              = Text $status.AMRunningMode
        antivirus         = [bool]$status.AntivirusEnabled
        real_time         = [bool]$status.RealTimeProtectionEnabled
        tamper_protection = [bool]$status.IsTamperProtected
        signatures_at     = Moment $status.AntivirusSignatureLastUpdated
        cloud             = [int]$set.MAPSReporting
        unwanted_apps     = [int]$set.PUAProtection
        excluded_paths      = @($set.ExclusionPath | Where-Object { $_ })
        excluded_types      = @($set.ExclusionExtension | Where-Object { $_ })
        excluded_processes  = @($set.ExclusionProcess | Where-Object { $_ })
        attack_surface_rules = @($set.AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 1 }).Count
    }
}
Read-List 'other_antivirus' { # Windows keeps this list on PCs, not on servers
    if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) {
        Get-CimInstance -Namespace root\SecurityCenter2 AntiVirusProduct | ForEach-Object { Text $_.displayName }
    }
}
Read-One 'audit_policy' { # As numbers, because the words depend on the language
    $file = Join-Path $env:TEMP "sentinel-audit-$PID.csv"
    try {
        $said = auditpol /backup /file:$file 2>&1
        if ($LASTEXITCODE -ne 0) { throw "auditpol: $said" }
        Text (Get-Content -LiteralPath $file -Raw)
    } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}

# ---- Accounts

Read-One 'security_policy' { # Password rules and who may do what
    $file = Join-Path $env:TEMP "sentinel-policy-$PID.inf"
    try {
        $said = secedit /export /cfg $file /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
        if (-not (Test-Path -LiteralPath $file)) { throw "secedit wrote nothing. It needs an administrator. $said" }
        Text (Get-Content -LiteralPath $file -Raw)
    } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}
Read-List 'users' {
    Get-LocalUser | ForEach-Object {
        [ordered]@{
            name              = Text $_.Name
            sid               = Text $_.SID
            enabled           = [bool]$_.Enabled
            password_required = [bool]$_.PasswordRequired
            password_set_at   = Moment $_.PasswordLastSet
            password_expires  = [bool]$_.PasswordExpires
            last_logon_at     = Moment $_.LastLogon
        }
    }
}
Read-List 'groups' {
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-580', 'S-1-5-32-551', 'S-1-5-32-578') {
        $group = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue
        if (-not $group) { continue }
        try {
            $members = @(Get-LocalGroupMember -SID $sid | ForEach-Object {
                [ordered]@{ name = Text $_.Name; sid = Text $_.SID; kind = Text $_.ObjectClass }
            })
        } catch {
            # Windows PowerShell gives up on a group that holds a deleted account. This older way doesn't.
            $members = @(([ADSI]"WinNT://$env:COMPUTERNAME/$($group.Name),group").Invoke('Members') | ForEach-Object {
                $path = $_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', '' -replace '/', '\'
                [ordered]@{ name = $path; sid = $null; kind = $null }
            })
        }
        [ordered]@{ sid = $sid; name = Text $group.Name; members = $members }
    }
}

# ---- Updates and certificates

Read-One 'updates' {
    $results = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results
    [ordered]@{ last_search_at = Moment $results.LastSearchSuccessDate; last_install_at = Moment $results.LastInstallationSuccessDate }
}
Read-List 'updates_waiting' {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $searcher.Online = $false # What Windows already knows, without asking a server
    $searcher.Search('IsInstalled=0 and IsHidden=0').Updates | ForEach-Object {
        [ordered]@{ title = Text $_.Title; severity = Text $_.MsrcSeverity }
    }
}
Read-List 'updates_history' {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    # Operations: 1 install, 2 remove. Results: 2 worked, 3 worked with errors, 4 failed, 5 cancelled
    if ($count) {
        $searcher.QueryHistory(0, [Math]::Min($count, 60)) | Where-Object Title | ForEach-Object {
            [ordered]@{ title = Text $_.Title; at = Moment $_.Date; operation = [int]$_.Operation; result = [int]$_.ResultCode }
        }
    }
}
Read-List 'hotfixes' {
    Get-CimInstance Win32_QuickFixEngineering | ForEach-Object {
        [ordered]@{ id = Text $_.HotFixID; kind = Text $_.Description; installed = Day $_.InstalledOn }
    }
}
Read-List 'restart_needed' { # The reasons, if any
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { 'Windows components' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { 'Windows Update' }
}
Read-List 'certificates' {
    Get-ChildItem Cert:\LocalMachine\My | ForEach-Object {
        $certificate = $_
        $size = try { [int]$certificate.PublicKey.Key.KeySize } catch { $null }
        [ordered]@{
            subject = Text $certificate.Subject; issuer = Text $certificate.Issuer
            thumbprint = Text $certificate.Thumbprint
            starts_at = Moment $certificate.NotBefore; ends_at = Moment $certificate.NotAfter
            algorithm = Text $certificate.SignatureAlgorithm.FriendlyName; key_bits = $size
            has_key = [bool]$certificate.HasPrivateKey
        }
    }
}

# ---- What starts by itself

$programs = @{}
function Note-Program($command) {
    $program = Get-Program $command
    if ($program) { $programs[$program] = $true }
    $program
}
Read-List 'services' {
    Get-CimInstance Win32_Service | ForEach-Object {
        $dll = $null
        if ($_.PathName -match '\\svchost\.exe') {
            $dll = Get-Value "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\Parameters" 'ServiceDll'
        }
        [ordered]@{
            name = Text $_.Name; display = Text $_.DisplayName
            state = Text $_.State; start = Text $_.StartMode; account = Text $_.StartName
            pid = [int]$_.ProcessId; command = Text $_.PathName
            program = Note-Program $_.PathName; library = Note-Program $dll
        }
    }
}
Read-List 'tasks' {
    Get-ScheduledTask | ForEach-Object {
        $task = $_
        [ordered]@{
            name = Text $task.TaskName; folder = Text $task.TaskPath; state = Text $task.State
            author = Text $task.Author; account = Text $(if ($task.Principal.UserId) { $task.Principal.UserId } else { $task.Principal.GroupId })
            highest = "$($task.Principal.RunLevel)" -eq 'Highest'
            actions = @($task.Actions | Where-Object { $_.Execute } | ForEach-Object {
                [ordered]@{ command = Text $_.Execute; arguments = Text $_.Arguments; program = Note-Program $_.Execute }
            })
        }
    }
}
Read-List 'autoruns' {
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce') {
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($name in $item.Property) {
            $command = Get-Value $key $name
            [ordered]@{ where = $key; name = Text $name; command = Text $command; program = Note-Program $command }
        }
    }
    foreach ($folder in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup") {
        Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
            [ordered]@{ where = $folder; name = Text $_.Name; command = Text $_.FullName; program = $null }
        }
    }
}
Read-List 'wmi_subscriptions' { # A hiding place that survives restarts
    Get-CimInstance -Namespace root\subscription __EventConsumer | ForEach-Object {
        [ordered]@{
            name = Text $_.Name; kind = Text $_.CimClass.CimClassName
            command = Text $(if ($_.CommandLineTemplate) { $_.CommandLineTemplate } elseif ($_.ScriptFileName) { $_.ScriptFileName })
        }
    }
}
Read-List 'debuggers' { # Programs that Windows starts in place of another
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
        $debugger = Get-Value $_.PSPath 'Debugger'
        if ($debugger) { [ordered]@{ program = Text $_.PSChildName; runs = Text $debugger } }
    }
}

# ---- Who signed those programs, and who may replace them

Read-List 'programs' {
    $facts.ports | ForEach-Object { if ($_.program) { $programs[$_.program] = $true } }
    foreach ($path in $programs.Keys) {
        if (Test-Missing $path) {
            [ordered]@{ path = $path; exists = $false }
            continue
        }
        $signature = try { Get-AuthenticodeSignature -LiteralPath $path } catch { $null }
        [ordered]@{
            path = $path; exists = $true
            signature = Text $signature.Status
            signer = Text $signature.SignerCertificate.Subject
            windows = [bool]$signature.IsOSBinary
        }
    }
}
Read-List 'search_path' { # Where Windows looks for a program that is called by name
    $path = Get-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'Path'
    "$path" -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim('"')) }
}
Read-One 'permissions' { # Of those programs and their folders, of the search path and of shared folders
    $found = [ordered]@{}
    $paths = @{}
    # Every folder above a program too: an unquoted path can start one from any of them,
    # and whoever may make a folder can make one that is missing.
    foreach ($path in @($programs.Keys) + @($facts.search_path)) {
        Get-Folders $path | ForEach-Object { $paths[$_] = $true }
    }
    $facts.shares | ForEach-Object { Get-Folders $_.path | Select-Object -First 1 | ForEach-Object { $paths[$_] = $true } }
    foreach ($path in $paths.Keys) {
        if ($path -match '^[A-Za-z]:$') { $path = "$path\" }
        # Empty: there is nothing there. Null: it could not be read.
        $found[$path] = if (Test-Missing $path) { '' } else { try { "$((Get-Acl -LiteralPath $path).Sddl)" } catch { $null } }
    }
    $found
}
