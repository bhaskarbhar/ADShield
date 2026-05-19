param(
    [string]$Server = "",
    [string]$Username = "",
    [string]$Password = "",
    [string]$OutputDir = "C:\ADShield\output"
)

# ==============================================================================
# ADShield - Automated Active Directory Data Collector (Forensic Edition)
# ==============================================================================
# Extracts all raw Active Directory data required for ADShield analysis.
# Supports both Local kerberos pass-through and Remote Explicit Credential binds.
# ==============================================================================

# ---------------------------------------------------------
# Dependency Validation
# ---------------------------------------------------------
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    Write-Host "[+] ActiveDirectory Module Loaded Successfully." -ForegroundColor Green
} catch {
    Write-Host ""
    Write-Host "[!] CRITICAL ERROR: Missing RSAT ActiveDirectory Module" -ForegroundColor Red
    Write-Host "    Because you are running ADShield from an external auditing machine," -ForegroundColor Yellow
    Write-Host "    you must install the Windows Remote Server Administration Tools (RSAT)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "    Please open a new PowerShell window as Administrator and run the following command:" -ForegroundColor White
    Write-Host "    Add-WindowsCapability -Online -Name RsaT.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" -ForegroundColor Cyan
    Write-Host ""
    Exit
}

# ---------------------------------------------------------
# Credential Engine & Connection Mapping
# ---------------------------------------------------------
$adParams = @{}
if ($Username -and $Password -and $Server) {
    Write-Host "[*] Processing Explicit Remote Credentials..." -ForegroundColor Cyan
    $securePassword = ConvertTo-SecureString $Password -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential ($Username, $securePassword)
    
    $adParams["Server"] = $Server
    $adParams["Credential"] = $cred
    Write-Host "[+] Remote Binding Configured for: $Username against $Server" -ForegroundColor Green
} else {
    Write-Host "[*] Running in Local / Kerberos Pass-Through Mode" -ForegroundColor Cyan
}

# 1. Setup Initial Directories
if (-Not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    Write-Host "[+] Created output directory at $OutputDir" -ForegroundColor Green
}

Write-Host "[*] Starting ADShield Data Collection Phase..." -ForegroundColor Cyan

# ---------------------------------------------------------
# 1. Password Policy Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting Password Policy..."
$policy = Get-ADDefaultDomainPasswordPolicy @adParams
if ($policy) {
    $policyObject = [PSCustomObject]@{
        DomainName             = $policy.DomainName
        MinPasswordLength      = $policy.MinPasswordLength
        PasswordHistoryCount   = $policy.PasswordHistoryCount
        ComplexityEnabled      = $policy.ComplexityEnabled
        MaxPasswordAgeDays     = $policy.MaxPasswordAge.Days
        MinPasswordAgeDays     = $policy.MinPasswordAge.Days
        LockoutThreshold       = $policy.LockoutThreshold
        LockoutDurationMinutes = $policy.LockoutDuration.TotalMinutes
        LockoutWindowMinutes   = $policy.LockoutObservationWindow.TotalMinutes
        CollectedAt            = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    }
    $policyObject | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "password_policy.json") -Encoding UTF8
}

# ---------------------------------------------------------
# 2. SPN / Kerberoast Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting Kerberoastable Service Principal Names (SPNs)..."
Get-ADUser -Filter * @adParams -Properties `
    ServicePrincipalName, PasswordNeverExpires, PasswordLastSet, LastLogonDate, MemberOf, Enabled, Description |
Where-Object { $_.ServicePrincipalName -and $_.Enabled -eq $true } |
ForEach-Object {
    $isPrivileged = $_.MemberOf -match "Domain Admins|Enterprise Admins|Administrators"
    [PSCustomObject]@{
        SamAccountName       = $_.SamAccountName
        DistinguishedName    = $_.DistinguishedName
        ServicePrincipalName = $_.ServicePrincipalName
        PasswordNeverExpires = $_.PasswordNeverExpires
        PasswordLastSet      = $_.PasswordLastSet
        LastLogonDate        = $_.LastLogonDate
        Enabled              = $_.Enabled
        IsPrivileged         = [bool]$isPrivileged
        Description          = $_.Description
    }
} | ConvertTo-Json -Depth 4 | Out-File (Join-Path $OutputDir "spn_accounts.json") -Encoding UTF8

# ---------------------------------------------------------
# 3. Privileged Accounts Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting Privileged Accounts..."
Get-ADUser -Filter * @adParams -Properties `
    MemberOf, PasswordNeverExpires, PasswordLastSet, LastLogonDate, Enabled, Description |
Where-Object {
    $_.MemberOf -match "Domain Admins|Enterprise Admins|Schema Admins|Administrators"
} |
ForEach-Object {
    $privGroups = $_.MemberOf | Where-Object {
        $_ -match "Domain Admins|Enterprise Admins|Schema Admins|Administrators"
    }
    [PSCustomObject]@{
        SamAccountName       = $_.SamAccountName
        DistinguishedName    = $_.DistinguishedName
        PrivilegedGroups     = $privGroups
        PasswordNeverExpires = $_.PasswordNeverExpires
        PasswordLastSet      = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString("o") } else { $null }
        LastLogonDate        = if ($_.LastLogonDate) { $_.LastLogonDate.ToString("o") } else { $null }
        Enabled              = $_.Enabled
        Description          = $_.Description
    }
} | ConvertTo-Json -Depth 4 | Out-File (Join-Path $OutputDir "privileged_accounts.json") -Encoding UTF8

# ---------------------------------------------------------
# 4. Stale Users Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting User Activity Data..."
Get-ADUser -Filter * @adParams -Properties `
    LastLogonDate, PasswordLastSet, Enabled, Description |
ForEach-Object {
    [PSCustomObject]@{
        SamAccountName    = $_.SamAccountName
        DistinguishedName = $_.DistinguishedName
        LastLogonDate     = if ($_.LastLogonDate) { $_.LastLogonDate.ToString("o") } else { $null }
        PasswordLastSet   = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString("o") } else { $null }
        Enabled           = $_.Enabled
        Description       = $_.Description
    }
} | ConvertTo-Json -Depth 4 | Out-File (Join-Path $OutputDir "users_activity.json") -Encoding UTF8

# ---------------------------------------------------------
# 5. Stale Computers Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting Computer Activity Data..."
Get-ADComputer -Filter * @adParams -Properties LastLogonDate, Enabled |
ForEach-Object {
    [PSCustomObject]@{
        Name              = $_.Name
        DistinguishedName = $_.DistinguishedName
        LastLogonDate     = if ($_.LastLogonDate) { $_.LastLogonDate.ToString("o") } else { $null }
        Enabled           = $_.Enabled
    }
} | ConvertTo-Json -Depth 4 | Out-File (Join-Path $OutputDir "computers_activity.json") -Encoding UTF8

# ---------------------------------------------------------
# 6. Service Accounts Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting Service Account Metrics..."
Get-ADUser -Filter * @adParams -Properties `
    PasswordNeverExpires, PasswordLastSet, LastLogonDate, Enabled, Description |
ForEach-Object {
    $isService = $_.SamAccountName -match '^(svc_|service)' -or
    ($_.Description -match 'service|application')

    if ($isService) {
        [PSCustomObject]@{
            SamAccountName       = $_.SamAccountName
            DistinguishedName    = $_.DistinguishedName
            PasswordNeverExpires = $_.PasswordNeverExpires
            PasswordLastSet      = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString("o") } else { $null }
            LastLogonDate        = if ($_.LastLogonDate) { $_.LastLogonDate.ToString("o") } else { $null }
            Enabled              = $_.Enabled
            Description          = $_.Description
        }
    }
} | ConvertTo-Json -Depth 4 | Out-File (Join-Path $OutputDir "service_accounts.json") -Encoding UTF8

# ---------------------------------------------------------
# 7. GPO Baseline Collector
# ---------------------------------------------------------
Write-Host "  -> Collecting Server & GPO Baseline (Registry)..."
$scriptBlock = {
    $b = @{}
    $b.SMBSigningRequired = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ErrorAction SilentlyContinue).RequireSecuritySignature
    $b.SMBv1Enabled = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue).State -eq "Enabled"
    $b.LDAPSigning = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -ErrorAction SilentlyContinue).LDAPServerIntegrity
    $b.LDAPChannelBinding = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -ErrorAction SilentlyContinue).LdapEnforceChannelBinding
    $b.NTLMLevel = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).LmCompatibilityLevel
    $b.AnonymousSIDEnum = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).RestrictAnonymous
    return $b
}

try {
    $baseline = $null
    if ($adParams["Credential"]) {
        $baseline = Invoke-Command -ComputerName $adParams["Server"] -Credential $adParams["Credential"] -ScriptBlock $scriptBlock -ErrorAction Stop
    } else {
        $baseline = Invoke-Command -ScriptBlock $scriptBlock -ErrorAction Stop
    }
    
    # Strip WinRM wrappers if present
    if ($baseline -and $baseline.PSComputerName) {
        $cleanBaseline = @{}
        $baseline.psobject.properties.name | Where-Object { $_ -match "^SMB|LDAP|NTLM|Anonymous" } | ForEach-Object {
            $cleanBaseline[$_] = $baseline.$_
        }
        $baseline = $cleanBaseline
    }

    $baseline | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "gpo_baseline.json") -Encoding UTF8
} catch {
    Write-Host "     [!] Failed to collect Remote Registry parameters. Verify WinRM is enabled on $Server." -ForegroundColor Yellow
}

# ---------------------------------------------------------
# 8. Domain Information & Topology Gathering
# ---------------------------------------------------------
Write-Host "  -> Collecting Domain Topology (Groups & Structure)..."

try {
    $domainInfo = Get-ADDomain @adParams
    $domainObj = [PSCustomObject]@{
        Name                 = $domainInfo.Name
        NetBIOSName          = $domainInfo.NetBIOSName
        DomainMode           = $domainInfo.DomainMode.ToString()
        Forest               = $domainInfo.Forest
        InfrastructureMaster = $domainInfo.InfrastructureMaster
        RIDMaster            = $domainInfo.RIDMaster
        PDCEmulator          = $domainInfo.PDCEmulator
    }
    $domainObj | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "domain_info.json") -Encoding UTF8
}
catch {
    Write-Host "     [!] Failed to collect Domain Info" -ForegroundColor Yellow
}

try {
    Get-ADGroup -Filter * @adParams -Properties Description, GroupCategory, GroupScope, Member |
    ForEach-Object {
        $memberCount = if ($_.Member) { @($_.Member).Count } else { 0 }
        [PSCustomObject]@{
            GroupName         = $_.Name
            DistinguishedName = $_.DistinguishedName
            GroupCategory     = $_.GroupCategory.ToString()
            GroupScope        = $_.GroupScope.ToString()
            MemberCount       = $memberCount
            Description       = $_.Description
        }
    } | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "domain_groups.json") -Encoding UTF8
}
catch {
    Write-Host "     [!] Failed to collect Domain Groups" -ForegroundColor Yellow
}

try {
    Write-Host "  -> Collecting Domain Controllers..."
    Get-ADDomainController -Filter * @adParams |
    ForEach-Object {
        [PSCustomObject]@{
            Hostname        = $_.Hostname
            IPv4Address     = $_.IPv4Address
            OperatingSystem = $_.OperatingSystem
            Site            = $_.Site
            IsGlobalCatalog = $_.IsGlobalCatalog
            IsReadOnly      = $_.IsReadOnly
        }
    } | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "domain_controllers.json") -Encoding UTF8
}
catch {
    Write-Host "     [!] Failed to collect Domain Controllers" -ForegroundColor Yellow
}

try {
    Write-Host "  -> Collecting Organizational Units (OUs)..."
    Get-ADOrganizationalUnit -Filter * @adParams -Properties Description, ProtectedFromAccidentalDeletion |
    ForEach-Object {
        [PSCustomObject]@{
            Name              = $_.Name
            DistinguishedName = $_.DistinguishedName
            Protected         = $_.ProtectedFromAccidentalDeletion
            Description       = $_.Description
        }
    } | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "domain_ous.json") -Encoding UTF8
}
catch {
    Write-Host "     [!] Failed to collect Organizational Units" -ForegroundColor Yellow
}

try {
    Write-Host "  -> Collecting Domain Trusts..."
    $trusts = Get-ADTrust -Filter * @adParams
    if ($trusts) {
        $trusts |
        ForEach-Object {
            [PSCustomObject]@{
                SourceName     = $_.SourceName
                TargetName     = $_.TargetName
                TrustType      = $_.TrustType
                TrustDirection = $_.TrustDirection
            }
        } | ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputDir "domain_trusts.json") -Encoding UTF8
    }
    else {
        # Create empty array if no trusts
        @() | ConvertTo-Json | Out-File (Join-Path $OutputDir "domain_trusts.json") -Encoding UTF8
    }
}
catch {
    Write-Host "     [!] Failed to collect Domain Trusts" -ForegroundColor Yellow
}

Write-Host "[+] Data collection complete! All JSON files saved to $OutputDir" -ForegroundColor Green
