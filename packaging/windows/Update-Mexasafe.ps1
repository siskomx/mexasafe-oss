# Publish a strictly newer signed Windows payload under the existing service.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'Update')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [string] $PayloadDirectory,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $InstalledVersion,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $InstalledSignerSha256,

    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $ExpectedVersion,

    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $SignerSha256,

    [Parameter(ParameterSetName = 'Update')]
    [switch] $ReviewOnly,

    [Parameter(ParameterSetName = 'Update')]
    [switch] $RequireReviewed,

    [Parameter(ParameterSetName = 'Update')]
    [switch] $EnableDesktopInstall,

    [Parameter(ParameterSetName = 'Update')]
    [ValidatePattern('\A[0-9A-F]{32}\z')]
    [string] $DesktopTaskId,

    [Parameter(Mandatory, ParameterSetName = 'Cancel')]
    [switch] $CancelPrepared
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

function Write-UpdateState {
    param($Key, $State, [string] $Phase)

    $values = @('1', $Phase, $State.OriginalVersion, $State.Version, $State.OriginalHash, $State.Hash, $State.Startup)
    $Key.SetValue('ReleaseUpdateState', ($values -join "`t"), [Microsoft.Win32.RegistryValueKind]::String)
    $Key.Flush()
}

function Get-UpdateManifestHash {
    param([string] $Directory)

    $manifest = Get-ReleasePayloadFile $Directory 'ReleaseManifest.psd1'
    if ($manifest.Length -gt 65536) { throw 'The release manifest is too large.' }
    (Get-FileHash -LiteralPath $manifest.FullName -Algorithm SHA256).Hash
}

function Publish-UpdateDirectories {
    param([string] $Destination, [string] $Previous, [string] $Prepared, [string] $Stage, $State)

    if (Test-Path -LiteralPath $Destination) {
        $hash = Get-UpdateManifestHash $Destination
        if ($hash -ceq $State.Hash -and (Test-Path -LiteralPath $Previous)) {
            # Rebuild the exact candidate after an interrupted publication.
            [System.IO.Directory]::Move($Destination, (Join-Path $Stage 'interrupted'))
        } elseif ($hash -ceq $State.OriginalHash -and -not (Test-Path -LiteralPath $Previous)) {
            [System.IO.Directory]::Move($Destination, $Previous)
        } else {
            throw 'The program directories do not match the prepared release update.'
        }
    } elseif (-not (Test-Path -LiteralPath $Previous)) {
        throw 'The previous program directory is missing.'
    }
    [System.IO.Directory]::Move($Prepared, $Destination)
}

function Get-CancelBaseline {
    param($State, [string] $InstalledVersion, [string] $Destination, [string] $Previous)

    if ($null -eq $State -or $State.Phase -cnotin @('prepared', 'cancelling', 'cancelled') -or
        $State.OriginalVersion -cne $InstalledVersion) {
        throw 'Cancellation requires a prepared update and its original release version.'
    }
    if (Test-Path -LiteralPath $Previous) {
        if ($State.Phase -ceq 'cancelled' -or
            ((Test-Path -LiteralPath $Destination) -and (Get-UpdateManifestHash $Destination) -cne $State.Hash)) {
            throw 'The program directories do not match the cancellation state.'
        }
        $baseline = $Previous
    } else {
        $baseline = $Destination
    }
    if (-not (Test-Path -LiteralPath $baseline) -or (Get-UpdateManifestHash $baseline) -cne $State.OriginalHash) {
        throw 'The original approved release is unavailable for cancellation.'
    }
    $baseline
}

function Restore-UpdateBaseline {
    param([string] $Destination, [string] $Previous, [string] $Stage)

    if (Test-Path -LiteralPath $Destination) {
        [System.IO.Directory]::Move($Destination, (Join-Path $Stage 'cancelled-image'))
    }
    [System.IO.Directory]::Move($Previous, $Destination)
}

function Wait-ForDesktopExit {
    param([string] $InstalledDirectory)

    $image = Join-Path $InstalledDirectory 'vault-desktop.exe'
    $wait = [System.Diagnostics.Stopwatch]::StartNew()
    do {
        $running = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='vault-desktop.exe'" |
            Where-Object { $_.ExecutablePath -ieq $image })
        if ($running.Count -eq 0) { return }
        Start-Sleep -Milliseconds 250
    } while ($wait.Elapsed.TotalSeconds -lt 30)
    throw 'Close all installed Mexasafe desktop windows before requesting installation again.'
}

function Publish-DesktopUpdateTask {
    param(
        [Microsoft.Win32.RegistryKey] $Key,
        [string] $Review,
        [string] $Stage,
        [string] $ProgramFiles,
        [string] $InstalledVersion,
        [string] $InstalledSigner,
        [string] $CandidateVersion,
        [string] $CandidateSigner
    )

    $id = [guid]::NewGuid().ToString('N').ToUpperInvariant()
    $taskName = 'MexasafeReviewedUpdate-' + $id
    $published = Join-Path $ProgramFiles ('Mexasafe.review.' + $id)
    $tools = @('Update-Mexasafe.ps1', 'Test-ReleasePayload.ps1', 'ReleasePayload.psm1')
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'CompanionAccount.psm1') -PathType Leaf) {
        $tools += 'CompanionAccount.psm1'
    }
    Copy-InstallPayload $PSScriptRoot $Stage $tools
    foreach ($name in $tools) {
        Assert-ReleaseSignature (Get-ReleasePayloadFile $Stage $name) $CandidateSigner
    }

    # Move the already private directory. The scheduled action uses only
    # these protected copies and the reviewed, restaged payload.
    [System.IO.Directory]::Move($Stage, $published)
    $registered = $false
    $record = $Review + [char]9 + $id
    try {
        $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        $script = Join-Path $published 'Update-Mexasafe.ps1'
        $payload = Join-Path $published 'payload'
        $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File "{0}" -PayloadDirectory "{1}" -InstalledVersion {2} -InstalledSignerSha256 {3} -ExpectedVersion {4} -SignerSha256 {5} -RequireReviewed -DesktopTaskId {6}' -f @(
            $script, $payload, $InstalledVersion, $InstalledSigner, $CandidateVersion, $CandidateSigner, $id
        )
        $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments -WorkingDirectory $published
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromMinutes(15))
        Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings | Out-Null
        $registered = $true

        # The desktop asks Windows for administrator consent. Keep the
        # task callable only by administrators or the operating system.
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        $task = $scheduler.GetFolder('\').GetTask($taskName)
        $taskDacl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
        $task.SetSecurityDescriptor($taskDacl, 0x10)
        $expectedDacl = [System.Security.AccessControl.RawSecurityDescriptor]::new($taskDacl)
        $actualDacl = [System.Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(4))
        $access = [System.Security.AccessControl.AccessControlSections]::Access
        if ($actualDacl.GetSddlForm($access) -cne $expectedDacl.GetSddlForm($access)) {
            throw 'The reviewed update task does not have its required security descriptor.'
        }
        $Key.SetValue('ReviewedReleaseUpdate', $record, [Microsoft.Win32.RegistryValueKind]::String)
        $Key.Flush()
    } catch {
        if ($Key.GetValue('ReviewedReleaseUpdate') -ceq $record) {
            $Key.DeleteValue('ReviewedReleaseUpdate', $false)
            $Key.Flush()
        }
        if ($registered) {
            Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
        }
        [System.IO.Directory]::Delete($published, $true)
        throw
    }
}

function Initialize-UpdateCompanionRuntime {
    param([Microsoft.Win32.RegistryKey] $Key, [string] $ServiceImage, [string] $ServiceSid,
        [string] $Stage, [string] $Signer, [switch] $MaintainExistingAccounts)

    $runtime = Get-MexasafeCompanionRuntime $ServiceImage
    if ($null -ne $runtime -and !$MaintainExistingAccounts) { return }
    $policy = Read-MexasafeInstalledBrokerPolicy $Key $ServiceSid
    if (!(Test-MexasafePolicyUsesCompanion $policy)) {
        if ($null -eq $runtime -and ((Test-MexasafePolicyUsesReleaseBrowser $policy ([IO.Path]::GetDirectoryName($ServiceImage))) -or
            (Test-MexasafePolicyUsesSignedInWorkspaceDesktop $policy))) {
            Register-MexasafeCompanionRuntime $ServiceImage $ServiceSid -IfMissing
        }
        return
    }
    if (!(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'CompanionAccount.psm1') -PathType Leaf)) {
        throw 'Updating a companion app policy requires the release companion maintenance module.'
    }
    $maintenance = New-InstallDirectory (Join-Path $Stage 'companion-maintenance') 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $tools = 'CompanionAccount.psm1', 'ReleasePayload.psm1'
    Copy-InstallPayload $PSScriptRoot $maintenance $tools
    foreach ($name in $tools) {
        Assert-ReleaseSignature (Get-ReleasePayloadFile $maintenance $name) $Signer
    }
    Import-Module (Join-Path $maintenance 'CompanionAccount.psm1') -Scope Local
    if ($null -ne $runtime) { Stop-MexasafeCompanionRuntime $ServiceImage }
    Initialize-MexasafeInstalledCompanionAccounts $Key $ServiceSid
    Register-MexasafeCompanionRuntime $ServiceImage $ServiceSid -IfMissing
}

if ($ReviewOnly -and $RequireReviewed) {
    throw 'Choose review or installation of a reviewed update.'
}
if (($EnableDesktopInstall -and -not $ReviewOnly) -or
    ($DesktopTaskId -and -not $RequireReviewed)) {
    throw 'Desktop installation requires a reviewed and provisioned update.'
}
$cancel = $CancelPrepared.IsPresent
if (-not $cancel -and [version] $ExpectedVersion -le [version] $InstalledVersion) {
    throw 'The update must be strictly newer than the installed release.'
}
$architecture = Get-NativeReleaseArchitecture
$programFiles = Get-ProtectedProgramFiles
$destination = Join-Path $programFiles 'Mexasafe'
$previous = Join-Path $programFiles 'Mexasafe.update.previous'
$serviceImage = Join-Path $destination 'vault-service.exe'
$stagePath = Join-Path $programFiles ('Mexasafe.update.' + [guid]::NewGuid().ToString('N'))
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$machine = $null
$key = $null
$startupKey = $null
$service = $null
$stage = $null
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) {
        throw 'Another Mexasafe maintenance operation is active.'
    }
    if (Test-Path -LiteralPath (Join-Path $programFiles 'Mexasafe.repair.previous')) {
        throw 'Finish the interrupted Mexasafe repair before updating.'
    }
    $registration = Get-CimInstance -ClassName Win32_Service -Filter "Name='Mexasafe'"
    if ($null -eq $registration -or $registration.PathName -ine ('"' + $serviceImage + '"')) {
        throw 'The service registration does not identify the installed release.'
    }
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
    $startupKey = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Services\Mexasafe', $true)
    if ($null -eq $key -or $null -eq $startupKey) {
        throw 'The Mexasafe machine registration is missing.'
    }
    Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
    Assert-NoPendingWorkspaceRepair $key
    Assert-NoPendingRestorePolicy $key
    Assert-WorkspaceDriverRebootComplete $key
    $serviceSid = Read-BrokerIdentityRecord ($key.GetValue('BrokerIdentity')) $serviceImage
    $state = Read-UpdateState ($key.GetValue('ReleaseUpdateState'))
    if ($DesktopTaskId) {
        $offer = $key.GetValue('ReviewedReleaseUpdate')
        if ($offer -isnot [string] -or -not $offer.EndsWith(([string][char]9 + $DesktopTaskId), [StringComparison]::Ordinal) -or
            ($null -ne $state -and $state.Phase -cnotin @('installed', 'cancelled'))) {
            throw 'The desktop installation task is no longer authorized.'
        }
        $expectedTaskStage = Join-Path $programFiles ('Mexasafe.review.' + $DesktopTaskId)
        if ($PSScriptRoot -ine $expectedTaskStage -or $PayloadDirectory -ine (Join-Path $expectedTaskStage 'payload')) {
            throw 'The desktop installation task does not identify its protected stage.'
        }
        Wait-ForDesktopExit $destination
    }


    $privateDacl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $verifier = Join-Path $PSScriptRoot 'Test-ReleasePayload.ps1'
    if ($cancel) {
        foreach ($path in @($destination, $previous)) {
            if (Test-Path -LiteralPath $path) { Assert-PublishedReleaseDirectory $path }
        }
        $baseline = Get-CancelBaseline $state $InstalledVersion $destination $previous
        & $verifier -PayloadDirectory $baseline -ExpectedVersion $InstalledVersion -Architecture $architecture -SignerSha256 $InstalledSignerSha256
        $workspace = (Read-ReleasePayloadManifest $baseline).Format -eq 4
        if ($workspace) { Assert-WorkspaceBrokerDependency $startupKey }
        if ($state.Phase -ceq 'cancelled') {
            if ($workspace) { Confirm-WorkspaceDriverRegistration $machine $baseline }
            $key.DeleteValue('ReviewedReleaseUpdate', $false)
            $key.Flush()
            return
        }

        $service = Get-Service -Name Mexasafe
        if ($baseline -ceq $previous -and
            ($service.Status -ne 'Stopped' -or (Get-MexasafeServiceStartupMode $startupKey) -cne 'disabled')) {
            throw 'The service must have remained stopped and disabled after update publication.'
        }
        Set-MexasafeServiceStartupMode $startupKey 'disabled'
        Stop-MexasafeService $service
        Stop-MexasafeCompanionRuntime $serviceImage
        Write-UpdateState $key $state 'cancelling'
        $publishedCandidate = ''
        if ($baseline -ceq $previous -and (Test-Path -LiteralPath $destination)) {
            Assert-InstalledReleaseInventory $destination $state.Hash
            $publishedCandidate = $destination
        }
        if ($workspace) {
            Register-WorkspaceDriver $machine $baseline -ReplaceVerifiedPayload $publishedCandidate
            Set-WorkspaceDriverLoaded $true
        }
        if ($baseline -ceq $previous) {
            $stage = New-InstallDirectory $stagePath $privateDacl
            Restore-UpdateBaseline $destination $previous $stage
            Assert-PublishedReleaseDirectory $destination
        }
        Set-ReleaseApplicationDigests $machine $serviceSid $destination
        Set-MexasafeServiceStartupMode $startupKey $state.Startup
        Write-UpdateState $key $state 'cancelled'
        $key.DeleteValue('ReviewedReleaseUpdate', $false)
        $key.Flush()
        return
    }

    if ($null -ne $state -and $state.Phase -ceq 'cancelling') {
        throw 'Resume the pending update cancellation before starting another update.'
    }
    if ($ReviewOnly -and $null -ne $state -and $state.Phase -cnotin @('installed', 'cancelled')) {
        throw 'Complete the pending update before reviewing another release.'
    }
    $source = Get-ReleasePayloadDirectory $PayloadDirectory
    $stage = New-InstallDirectory $stagePath $privateDacl
    $payload = New-InstallDirectory (Join-Path $stage 'payload') $privateDacl
    $names = @(Copy-ReleasePayloadToStage $source $payload)
    & $verifier -PayloadDirectory $payload -ExpectedVersion $ExpectedVersion -Architecture $architecture -SignerSha256 $SignerSha256
    $format = (Read-ReleasePayloadManifest $payload).Format
    $workspace = $format -eq 4
    if ($workspace) { Assert-WorkspaceBrokerDependency $startupKey }
    $newHash = Get-UpdateManifestHash $payload

    if ($null -eq $state -or $state.Phase -cin @('installed', 'cancelled')) {
        if (Test-Path -LiteralPath $previous) {
            throw 'An earlier update directory requires recovery.'
        }
        if ($null -ne $state -and $state.Phase -ceq 'installed' -and $state.Version -ceq $ExpectedVersion -and
            $state.OriginalVersion -ceq $InstalledVersion -and $state.Hash -ceq $newHash) {
            if ($ReviewOnly) { throw 'The candidate is already installed.' }
            Assert-PublishedReleaseDirectory $destination
            & $verifier -PayloadDirectory $destination -ExpectedVersion $ExpectedVersion -Architecture $architecture -SignerSha256 $SignerSha256
            if ((Get-UpdateManifestHash $destination) -cne $state.Hash) { throw 'The installed release digest changed.' }
            if ($workspace) { Confirm-WorkspaceDriverRegistration $machine $destination }
            & (Join-Path $destination 'Register-AuditEventSource.ps1')
            Set-ReleaseApplicationDigests $machine $serviceSid $destination
            if ($format -ge 5) {
                Initialize-UpdateCompanionRuntime $key $serviceImage $serviceSid $stage $SignerSha256
                Set-MexasafeExplorerRegistration $destination
                # ADR 0799: the boot task must name the installed WinFsp driver.
                Sync-WinFspDriverTask (Read-MexasafeInstalledBrokerPolicy $key $serviceSid)
            }
            return
        }
        Assert-PublishedReleaseDirectory $destination
        & $verifier -PayloadDirectory $destination -ExpectedVersion $InstalledVersion -Architecture $architecture -SignerSha256 $InstalledSignerSha256
        $installedFormat = (Read-ReleasePayloadManifest $destination).Format
        if (($installedFormat -eq 4) -ne $workspace) {
            throw 'This update would change the broker driver dependency. Use a fresh installation for a different package type.'
        }
        if (($installedFormat -ge 5) -ne ($format -ge 5)) {
            throw 'Use a fresh installation to change Explorer namespace registration.'
        }
        if ($installedFormat -ge 6 -and $format -lt 6) {
            throw 'The update must retain the companion profile runtime.'
        }
        if (($installedFormat -ge 3) -ne ($format -ge 3)) {
            throw 'This update would change the installed application image policy. Use a fresh installation for the new image policy.'
        }
        if ($workspace) { Confirm-WorkspaceDriverRegistration $machine $destination }
        $oldHash = Get-UpdateManifestHash $destination
        if ($null -ne $state) {
            $activeVersion = if ($state.Phase -ceq 'cancelled') { $state.OriginalVersion } else { $state.Version }
            $activeHash = if ($state.Phase -ceq 'cancelled') { $state.OriginalHash } else { $state.Hash }
            if ($activeVersion -cne $InstalledVersion -or $activeHash -cne $oldHash) {
                throw 'The installed release does not match the protected version record.'
            }
        }
        $review = @(
            '1', $InstalledVersion, $ExpectedVersion, $architecture,
            $InstalledSignerSha256.ToUpperInvariant(), $SignerSha256.ToUpperInvariant(), $oldHash, $newHash
        ) -join "`t"
        if ($ReviewOnly) {
            if ($EnableDesktopInstall) {
                Publish-DesktopUpdateTask $key $review $stage $programFiles $InstalledVersion $InstalledSignerSha256 $ExpectedVersion $SignerSha256
                $stage = $null
            } else {
                $key.SetValue('ReviewedReleaseUpdate', $review, [Microsoft.Win32.RegistryValueKind]::String)
                $key.Flush()
            }
            return
        }
        if ($RequireReviewed) {
            $approved = $key.GetValue('ReviewedReleaseUpdate')
            $expected = if ($DesktopTaskId) { $review + [char]9 + $DesktopTaskId } else { $review }
            $reviewed = $approved -ceq $expected
            if (-not $DesktopTaskId -and $approved -is [string]) {
                $reviewed = $reviewed -or $approved -cmatch ('\A' + [regex]::Escape($review) + '\t[0-9A-F]{32}\z')
            }
            if (-not $reviewed) {
                throw 'Review the exact signed update before installation.'
            }
        }
        $state = [pscustomobject] @{
            Phase = 'prepared'
            OriginalVersion = $InstalledVersion
            Version = $ExpectedVersion
            OriginalHash = $oldHash
            Hash = $newHash
            Startup = Get-MexasafeServiceStartupMode $startupKey
        }
        Write-UpdateState $key $state 'prepared'
    } elseif ($state.OriginalVersion -cne $InstalledVersion -or $state.Version -cne $ExpectedVersion -or
        $state.Hash -cne $newHash) {
        throw 'Retry the pending update with its original approved release.'
    }

    $key.DeleteValue('ReviewedReleaseUpdate', $false)
    $key.Flush()
    if (Test-Path -LiteralPath $previous) {
        Assert-PublishedReleaseDirectory $previous
        Assert-InstalledReleaseInventory $previous $state.OriginalHash
    }
    if ($state.Phase -ceq 'prepared') {
        $service = Get-Service -Name Mexasafe
        if ((Test-Path -LiteralPath $previous) -and $service.Status -ne 'Stopped') {
            throw 'An interrupted update has a running service. Its active image requires review.'
        }
        Set-MexasafeServiceStartupMode $startupKey 'disabled'
        Stop-MexasafeService $service
        Stop-MexasafeCompanionRuntime $serviceImage
        if (Test-Path -LiteralPath $destination) {
            Assert-PublishedReleaseDirectory $destination
            $current = Get-UpdateManifestHash $destination
            if ($current -cnotin @($state.OriginalHash, $state.Hash)) {
                throw 'The program directory does not match the prepared release update.'
            }
            Assert-InstalledReleaseInventory $destination $current
        }
        $publish = New-InstallDirectory (Join-Path $stage 'publish') (Get-PublishedReleaseDacl)
        Copy-InstallPayload $payload $publish $names -Published
        Publish-UpdateDirectories $destination $previous $publish $stage $state
        Assert-PublishedReleaseDirectory $destination
        & $verifier -PayloadDirectory $destination -ExpectedVersion $ExpectedVersion -Architecture $architecture -SignerSha256 $SignerSha256
        if ((Get-UpdateManifestHash $destination) -cne $state.Hash) { throw 'The published release digest changed.' }
        if ($workspace) {
            # Publish both payloads before switching so cancellation can identify the registered driver.
            Register-WorkspaceDriver $machine $destination -ReplaceVerifiedPayload $previous
            Set-WorkspaceDriverLoaded $true
        }
        Write-UpdateState $key $state 'committed'
    } else {
        if (-not (Test-Path -LiteralPath $destination)) {
            $service = Get-Service -Name Mexasafe
            if ($service.Status -ne 'Stopped') {
                throw 'The committed update has a running service without its program directory.'
            }
            Set-MexasafeServiceStartupMode $startupKey 'disabled'
            $publish = New-InstallDirectory (Join-Path $stage 'publish') (Get-PublishedReleaseDacl)
            Copy-InstallPayload $payload $publish $names -Published
            [System.IO.Directory]::Move($publish, $destination)
        }
        Assert-PublishedReleaseDirectory $destination
        & $verifier -PayloadDirectory $destination -ExpectedVersion $ExpectedVersion -Architecture $architecture -SignerSha256 $SignerSha256
        if ((Get-UpdateManifestHash $destination) -cne $state.Hash) { throw 'The committed release digest changed.' }
    }

    if ($workspace) { Confirm-WorkspaceDriverRegistration $machine $destination }
    & (Join-Path $destination 'Register-AuditEventSource.ps1')
    Set-ReleaseApplicationDigests $machine $serviceSid $destination
    if ($format -ge 5) {
        Initialize-UpdateCompanionRuntime $key $serviceImage $serviceSid $stage $SignerSha256 -MaintainExistingAccounts
        Set-MexasafeExplorerRegistration $destination
        # ADR 0799: the boot task must name the installed WinFsp driver.
        Sync-WinFspDriverTask (Read-MexasafeInstalledBrokerPolicy $key $serviceSid)
    }
    if (Test-Path -LiteralPath $previous) {
        [System.IO.Directory]::Move($previous, (Join-Path $stage 'retired'))
    }
    # A stale uninstall marker can survive a completed reactivation.
    $key.DeleteValue('RetiredManifestSha256', $false)
    $key.DeleteValue('RetainedBrokerIdentity', $false)
    Set-MexasafeServiceStartupMode $startupKey $state.Startup
    Write-UpdateState $key $state 'installed'
} finally {
    if ($null -ne $service) { $service.Dispose() }
    if ($null -ne $startupKey) { $startupKey.Dispose() }
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    if ($null -ne $stage -and (Test-Path -LiteralPath $stage)) {
        [System.IO.Directory]::Delete($stage, $true)
    }
}
