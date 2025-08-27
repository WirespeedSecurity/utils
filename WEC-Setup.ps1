# WEC-Setup.ps1
# Purpose: Configure a Windows server to collect Windows Event Log events from other Windows endpoints running WEF.
# Minimum supported version: Windows Server 2016 with PowerShell 5.1

$scriptVersion = "1.0.0"

# Check for admin privileges
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log "This script must be run as an administrator. Exiting." "ERROR"
    exit 1
}

try {
    Write-Log "Configuring WEC server..."
    $winrmStatus = winrm qc /q 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Log "Failed to enable WinRM: $winrmStatus" "ERROR"
        throw "WinRM configuration failed."
    }
    Write-Log "WinRM enabled."

    Set-Service -Name wecsvc -StartupType Automatic
    Start-Service -Name wecsvc

    $wecStatus = wecutil qc /q 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Log "Failed to enable WEC service: $wecStatus" "ERROR"
        throw "WEC service configuration failed."
    }
    Write-Log "WEC service enabled."

    $group = "Event Log Readers"
    $account = "NT AUTHORITY\Network Service"
    $isMember = Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $account }
    if (-not $isMember) {
        Add-LocalGroupMember -Group $group -Member $account -ErrorAction Stop
        Write-Log "Added $account to $group."
    } else {
        Write-Log "$account is already a member of $group."
    }

    $firewallRuleHttp = Get-NetFirewallRule -Name "WinRM HTTP for WEF" -ErrorAction SilentlyContinue
    if (-not $firewallRuleHttp) {
        New-NetFirewallRule -Name "WinRM HTTP for WEF" -DisplayName "WinRM HTTP for WEF" -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -ErrorAction Stop
    }
    $firewallRuleHttps = Get-NetFirewallRule -Name "WinRM HTTPS for WEF" -ErrorAction SilentlyContinue
    if (-not $firewallRuleHttps) {
        New-NetFirewallRule -Name "WinRM HTTPS for WEF" -DisplayName "WinRM HTTPS for WEF" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -ErrorAction Stop
    }
    Write-Log "Firewall ports 5985 (HTTP) and 5986 (HTTPS) opened."

    $regPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager"
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }
    Set-ItemProperty -Path $regPath -Name "1" -Value "Server=http://localhost:5985/wsman/,Refresh=60" -Type String -Force
    Write-Log "Configured WEF to forward events to localhost."

    $subscriptionName = "Security and PowerShell Events"
    wecutil ds $subscriptionName 2>&1
    $subscriptionXml = @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
<SubscriptionId>$subscriptionName</SubscriptionId>
<SubscriptionType>SourceInitiated</SubscriptionType>
<Description>Collects security, PowerShell, system, and application events</Description>
<Enabled>true</Enabled>
<Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
<ConfigurationMode>Custom</ConfigurationMode>
<Delivery Mode="Push">
    <Batching>
        <MaxLatencyTime>60000</MaxLatencyTime>
    </Batching>
    <PushSettings>
        <Heartbeat Interval='60000'/>
    </PushSettings>
</Delivery>
<AllowedSourceDomainComputers>
    O:BAG:SYD:(A;;GA;;;WD)
</AllowedSourceDomainComputers>
<Query>
    <![CDATA[
        <QueryList>
            <Query Id="0">
                <Select Path="Security">*</Select>
                <Select Path="Microsoft-Windows-PowerShell/Operational">*</Select>
                <Select Path="Windows PowerShell">*</Select>
                <Select Path="System">*</Select>
                <Select Path="Application">*</Select>
            </Query>
        </QueryList>
    ]]>
</Query>
<ReadExistingEvents>true</ReadExistingEvents>
<TransportName>HTTP</TransportName>
<ContentFormat>RenderedText</ContentFormat>
<Locale Language="en-US"/>
<LogFile>ForwardedEvents</LogFile>
</Subscription>
"@
    $tempFile = "$env:TEMP\wef_subscription.xml"
    Set-Content -Path $tempFile -Value $subscriptionXml -Force
    Write-Log "Creating subscription with XML at $tempFile"
    $wecutilOutput = wecutil cs $tempFile
    if ($LASTEXITCODE -ne 0) {
        Write-Log "Failed to create WEF subscription. Wecutil output: $wecutilOutput" "ERROR"
        throw "Subscription creation failed."
    }
    Remove-Item $tempFile
    Write-Log "WEF subscription '$subscriptionName' created."
    
    $taskName = "Wirespeed-Forwarder"
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
        Write-Log "Existing scheduled task '$taskName' deleted."
    }

    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`""
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 9999)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Forwards WEC events to upstream server" -ErrorAction Stop
    Write-Log "Scheduled task '$taskName' created to run every minute as SYSTEM."
    Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
    Write-Log "Scheduled task '$taskName' started."

    Write-Log "Installation completed successfully."
    exit 0
} catch {
    Write-Log "ERROR: $($_.Exception.Message)`nStack Trace: $($_.ScriptStackTrace)" "ERROR"
    exit 1
}
