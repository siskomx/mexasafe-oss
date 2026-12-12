# Analyze, prepare, verify, or apply an application profile.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'Installed')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ReviewWindow')]
    [switch] $ReviewWindow,

    [Parameter(Mandatory, ParameterSetName = 'Analyze')]
    [switch] $Analyze,

    [Parameter(Mandatory, ParameterSetName = 'Analyze')]
    [Parameter(ParameterSetName = 'Prepare')]
    [string] $AnalysisReportPath,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $ReviewedAnalysisSha256,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidateCount(1, 128)]
    [string[]] $ReviewedComponentPath,

    [Parameter(ParameterSetName = 'Analyze')]
    [DateTime] $AnalysisStart = [DateTime]::MinValue,

    [Parameter(ParameterSetName = 'Analyze')]
    [DateTime] $AnalysisEnd = [DateTime]::MinValue,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateRange(1, [uint32]::MaxValue)]
    [uint32] $StartupProcessId,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateCount(1, 16)]
    [string[]] $TraceExternalExecutable,

    [Parameter(ParameterSetName = 'Analyze')]
    [Parameter(ParameterSetName = 'Trace')]
    [string] $AnalysisTracePath,

    [Parameter(Mandatory, ParameterSetName = 'Trace')]
    [ValidateSet('Start', 'Stop')]
    [string] $TraceAction,

    [Parameter(Mandatory, ParameterSetName = 'Trace')]
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9-]{0,31}\z')]
    [string] $TraceRunId,

    [Parameter(ParameterSetName = 'Trace')]
    [ValidateRange(128, 2048)]
    [int] $TraceMaximumMiB = 128,

    [Parameter(ParameterSetName = 'Trace')]
    [switch] $TraceFileActivityOnly,

    [Parameter(ParameterSetName = 'Trace')]
    [switch] $TraceChildProcessMitigations,

    [Parameter(ParameterSetName = 'Analyze')]
    [string[]] $WorkspaceTraceRoot,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateCount(1, 8)]
    [string[]] $WorkspaceTraceDocument,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateCount(1, 8)]
    [string[]] $ControlTraceRoot,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateCount(1, 8)]
    [string[]] $ControlTraceDocument,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidatePattern('\A\.[A-Za-z0-9][A-Za-z0-9._-]{0,30}\z')]
    [string[]] $FileExtension,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateSet('view', 'view-edit', IgnoreCase = $false)]
    [string] $RequireWorkflowAccess,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateSet('winfsp', 'winfsp-local', 'dokany', IgnoreCase = $false)]
    [string] $ExpectedWorkspaceProvider,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateSet('strict-signed-in', 'strict-companion-desktop', 'contained-companion-desktop',
        'contained-signed-in', 'contained-signed-in-desktop', IgnoreCase = $false)]
    [string] $ExpectedLaunchContext,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateSet('app-directory', 'workspace-file', 'workspace-omit', 'custom', IgnoreCase = $false)]
    [string] $ExpectedLaunchForm,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateScript({ $_ -cmatch '\A(?!0{64}\z)[0-9a-f]{64}\z' })]
    [string] $ExpectedProfileRevision,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateCount(1, 16)]
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z')]
    [string[]] $ComProgId,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidateCount(1, 16)]
    [ValidateScript({ $_ -ne [Guid]::Empty })]
    [Guid[]] $ComClassId,

    [Parameter(ParameterSetName = 'Analyze')]
    [ValidatePattern('\AS-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}\z')]
    [string] $ComLaunchSid,

    [Parameter(Mandatory, ParameterSetName = 'Installed')]
    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [Parameter(Mandatory, ParameterSetName = 'Candidate')]
    [Parameter(ParameterSetName = 'Analyze')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $ProfileId,

    [Parameter(Mandatory, ParameterSetName = 'Candidate')]
    [string] $CandidatePolicyPath,

    [Parameter(Mandatory, ParameterSetName = 'Candidate')]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $CandidatePolicySha256,

    [Parameter(ParameterSetName = 'Candidate')]
    [switch] $Apply,

    [Parameter(ParameterSetName = 'Candidate')]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $ExpectedInstalledPolicySha256,

    [Parameter(Mandatory, ParameterSetName = 'Decline')]
    [switch] $DeclineReview,

    [Parameter(Mandatory, ParameterSetName = 'Decline')]
    [Parameter(ParameterSetName = 'Candidate')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $ReviewVaultId,

    [Parameter(Mandatory, ParameterSetName = 'Decline')]
    [Parameter(ParameterSetName = 'Candidate')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $ReviewTicket,

    [Parameter(ParameterSetName = 'Candidate')]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $ReviewedInstallerSha256,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [Parameter(Mandatory, ParameterSetName = 'Analyze')]
    [string] $ApplicationPath,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $HashOnly,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $PermitSignedUpdates,

    [Parameter(ParameterSetName = 'Prepare')]
    [string] $PolicyTemplatePath,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z')]
    [string] $RegisteredOpenProgId,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [string] $Label,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $VaultId,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string[]] $ResourceId,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidatePattern('\A(?!0{32}/)[0-9a-fA-F]{32}/(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string[]] $ProtectedFolderScope,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [ValidateSet('view', 'view-edit', IgnoreCase = $false)]
    [string] $Access,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidateSet('broker-named-workspace-v1', 'broker-ipc-v1', 'broker-read-handle-v1',
        'broker-read-handle-write-back-v1', IgnoreCase = $false)]
    [string] $Endpoint = 'broker-named-workspace-v1',

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidateSet('winfsp', 'winfsp-local', 'dokany', IgnoreCase = $false)]
    [string] $WorkspaceProvider,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $CompanionWorkspace,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidateSet('strict', 'contained', IgnoreCase = $false)]
    [string] $CompanionIsolation,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $SignedInContained,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $WorkspaceDesktopHooks,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $WorkspaceWorkingDirectory,

    [Parameter(ParameterSetName = 'Prepare')]
    [switch] $OmitWorkspaceFileArgument,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidateCount(1, 16)]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string[]] $WorkspaceAppHelper,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $WorkspaceLauncherSuccessor,

    [Parameter(ParameterSetName = 'Prepare')]
    [ValidateCount(1, 16)]
    [ValidatePattern('\A(?!0{32}/)[0-9a-fA-F]{32}/(?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}|\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\})\z')]
    [string[]] $LocalComHelper,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [string] $BasePolicyPath,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $BasePolicySha256,

    [Parameter(Mandatory, ParameterSetName = 'Prepare')]
    [string] $OutputPolicyPath,

    [ValidateRange(1, 86400)]
    [int] $TimeoutSeconds = 300
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

function Get-ApplicationPolicySha256 {
    param([byte[]] $Record)

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        [System.BitConverter]::ToString($sha256.ComputeHash($Record)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha256.Dispose()
    }
}

function Get-WorkflowExtensionFingerprint {
    param([string] $Extension, [string] $Build)

    if ($Extension -cnotmatch '\A\.[A-Za-z0-9][A-Za-z0-9_-]{0,30}\z' -or
        $Build -cnotmatch '\A(?!0{64}\z)[0-9A-Fa-f]{64}\z') { return }
    $buildBytes = [byte[]]::new(32)
    for ($i = 0; $i -lt $buildBytes.Length; $i++) {
        $buildBytes[$i] = [Convert]::ToByte($Build.Substring(2 * $i, 2), 16)
    }
    $prefix = [Text.Encoding]::ASCII.GetBytes('mexasafe-workflow-extension-v1')
    $suffix = [Text.Encoding]::ASCII.GetBytes($Extension.ToLowerInvariant())
    Get-ApplicationPolicySha256 ([byte[]]($prefix + $buildBytes + $suffix))
}

function Read-ExpectedApplicationPolicy {
    param([Microsoft.Win32.RegistryKey] $PolicyKey, [string] $ExpectedDigest)

    $active = $PolicyKey.GetValue('Configuration')
    if ($active -isnot [byte[]] -or $active.Length -eq 0 -or $active.Length -gt 262144 -or
        (Get-ApplicationPolicySha256 $active) -ine $ExpectedDigest) {
        throw 'The installed policy differs from the reviewed base. Review the current policy before applying the profile.'
    }
    return ,$active
}

function Assert-OnlySelectedApplicationProfileChanged {
    param([byte[]] $Base, [byte[]] $Candidate, [string] $Profile)

    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $selected = '\Adocument-profile(?:-[a-z-]+)?\t' + $Profile.ToLowerInvariant() + '\t'
    $baseLines = $utf8.GetString($Base).TrimEnd([char[]] "`r`n") -split '\r?\n'
    $candidateLines = $utf8.GetString($Candidate).TrimEnd([char[]] "`r`n") -split '\r?\n'
    $baseUnchanged = @($baseLines | Where-Object { $_ -inotmatch $selected })
    $candidateUnchanged = @($candidateLines | Where-Object { $_ -inotmatch $selected })
    if (($baseUnchanged -join "`n") -cne ($candidateUnchanged -join "`n")) {
        throw 'Applying one profile requires all other policy rows to match the installed base.'
    }
}

function Get-ApplicationProfileScopeRows {
    param([string] $Policy, [string] $Profile, [string] $Vault,
        [string[]] $Resources, [string[]] $Folders, [switch] $HashOnly)

    if (([bool] $Resources) -eq ([bool] $Folders)) {
        throw 'Select resource IDs or protected folder scopes for this application profile.'
    }
    if ($Folders -and $HashOnly) {
        throw 'Protected folder scope requires an executable with a trusted Authenticode signature.'
    }
    $scopes = @(if ($Folders) { $Folders } else { $Resources })
    $unique = @($scopes | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    if ($unique.Count -ne $scopes.Count) { throw 'Provide each scope only once.' }

    if ($Resources) {
        $unique | ForEach-Object { "document-profile-resource`t$Profile`t$Vault`t$_" }
        return
    }

    foreach ($scope in $unique) {
        $collection, $generation = $scope -split '/', 2
        $configuredFolder = "(?m)^(?:folder-migration|first-import)\t[0-9a-f]{32}\t$Vault\t$collection\t$generation\t"
        if ($Policy -inotmatch $configuredFolder) {
            throw 'The selected protected folder and key generation are missing from the reviewed base policy.'
        }
        "document-profile-collection`t$Profile`t$Vault`t$collection`t$generation"
    }
}

function Get-ApplicationTemplateRows {
    param([string] $Path, [string] $Profile)

    $item = Get-Item -LiteralPath $Path -Force
    if ($item -isnot [System.IO.FileInfo] -or $item.Length -gt 32768) {
        throw 'Select a profile template of at most 32 KiB.'
    }
    $transferLimitSeen = $false
    foreach ($line in Get-Content -LiteralPath $item.FullName -Encoding UTF8) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) { continue }
        $fields = $line.Split([char]9)
        if ($fields.Count -lt 3 -or $fields[1] -cne '@profile@' -or
            $fields[0] -cnotin @('document-profile-isolation', 'document-profile-arg', 'document-profile-environment', 'document-profile-setting', 'document-profile-transfer-limit')) {
            throw 'A template may contain only isolation, launch argument, environment, required setting, and transfer limit rows for @profile@.'
        }
        if ($fields[0] -ceq 'document-profile-transfer-limit') {
            $limit = [uint32]0
            if ($transferLimitSeen -or $fields.Count -ne 3 -or $fields[2] -cnotmatch '\A[1-9][0-9]{0,9}\z' -or
                ![uint32]::TryParse($fields[2], [ref]$limit) -or $limit -gt 1073741824) {
                throw 'Declare one transfer limit from 1 byte through 1 GiB in the reviewed template.'
            }
            $transferLimitSeen = $true
        }
        $fields[1] = $Profile
        $fields -join "`t"
    }
}

function Get-MachineOpenCommand {
    param([string] $ProgId)

    $verb = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("Software\Classes\$ProgId\shell\open")
    if ($null -eq $verb) { throw 'The selected ProgID has no machine-wide Open verb.' }
    try {
        if ($verb.GetSubKeyNames() -contains 'ddeexec' -or $verb.GetSubKeyNames() -contains 'DropTarget') {
            throw 'This Open verb uses DDE or a drop target. Review explicit protected launch arguments.'
        }
        $key = $verb.OpenSubKey('command')
        if ($null -eq $key) { throw 'The selected Open verb has no command.' }
        try {
            if ($key.GetValueNames() -contains 'DelegateExecute') {
                throw 'This Open verb delegates activation. Review explicit protected launch arguments.'
            }
            $command = $key.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($command -isnot [string]) { throw 'The selected Open command is missing or has an unsupported value type.' }
            return $command
        } finally { $key.Dispose() }
    } finally { $verb.Dispose() }
}

function ConvertFrom-RegisteredAppCommand {
    param([string] $Command)

    if ([string]::IsNullOrWhiteSpace($Command) -or $Command.Length -gt 8192 -or $Command -match '[\p{Cc}]') {
        throw 'The registered application command is empty or invalid.'
    }
    if (-not ('Mexasafe.NativeOpenCommand' -as [type])) {
        Add-Type -Namespace Mexasafe -Name NativeOpenCommand -MemberDefinition @'
[DllImport("shell32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
public static extern IntPtr CommandLineToArgvW(string command, out int count);
[DllImport("kernel32.dll", ExactSpelling = true)]
public static extern IntPtr LocalFree(IntPtr block);
'@
    }
    $count = 0
    $block = [Mexasafe.NativeOpenCommand]::CommandLineToArgvW($Command, [ref]$count)
    if ($block -eq [IntPtr]::Zero) { throw 'Windows could not parse the registered application command.' }
    try {
        if ($count -lt 1 -or $count -gt 18) { throw 'The registered application command has too many arguments.' }
        $marshal = [System.Runtime.InteropServices.Marshal]
        for ($index = 0; $index -lt $count; $index++) {
            $marshal::PtrToStringUni($marshal::ReadIntPtr($block, $index * [IntPtr]::Size))
        }
    } finally { $null = [Mexasafe.NativeOpenCommand]::LocalFree($block) }
}

function ConvertTo-ApplicationOpenRows {
    param([string] $Command, [string] $Executable, [string] $Profile, [int] $LeadingArguments)

    $commandArguments = @(ConvertFrom-RegisteredAppCommand $Command)
    if ($commandArguments.Count -lt 2 -or $commandArguments.Count + $LeadingArguments -gt 18) {
        throw 'The registered Open command requires one file argument and at most 16 fixed arguments.'
    }
    if (-not [string]::Equals($commandArguments[0], $Executable, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The registered Open command does not start the exact reviewed executable.'
    }
    $rows = [Collections.Generic.List[string]]::new()
    $fileArgument = $null
    foreach ($argument in ($commandArguments | Select-Object -Skip 1)) {
        if ($argument -in @('%1', '%L')) {
            if ($null -ne $fileArgument) { throw 'The registered Open command repeats its file argument.' }
            $fileArgument = $LeadingArguments + $rows.Count
        } else {
            if ($argument.Length -lt 1 -or $argument.Length -gt 256 -or $argument.Contains('%')) {
                throw 'The registered Open command contains an unsupported argument or substitution.'
            }
            $rows.Add("document-profile-arg`t$Profile`t$argument")
        }
    }
    if ($null -eq $fileArgument) { throw 'The registered Open command has no file argument.' }
    $rows.Add("document-profile-file-argument`t$Profile`t$fileArgument")
    return $rows.ToArray()
}

function Read-AppClassValue {
    param([Microsoft.Win32.RegistryKey] $Classes, [string] $Key, [string] $Name = '', [switch] $StrictString,
        [switch] $AllowExpandableString, [ref] $ValueKind)

    $child = $Classes.OpenSubKey($Key)
    if ($null -eq $child) { return $null }
    try {
        $value = $child.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value) { return $null }
        $limit = if ($AllowExpandableString) { 8192 } else { 4096 }
        $valid = $value -is [string] -and $value.Length -gt 0 -and $value.Length -le $limit -and $value -notmatch '[\p{Cc}]'
        if ($StrictString -or $ValueKind) {
            $kind = $child.GetValueKind($Name)
            $valid = $valid -and ($kind -eq 'String' -or ($AllowExpandableString -and $kind -eq 'ExpandString'))
            if ($StrictString -and !$valid) {
                $entry = if ($Name) { $Name } else { '(Default)' }
                throw "Invalid COM registration string at $Key ($entry)."
            }
            if ($ValueKind -and $valid) { $ValueKind.Value = [string]$kind }
        }
        if ($valid) { return $value }
        return $null
    } finally { $child.Dispose() }
}

function Test-AppClassValueExists {
    param([Microsoft.Win32.RegistryKey] $Classes, [string] $Key, [string] $Name = '')

    $child = $Classes.OpenSubKey($Key)
    if (!$child) { return $false }
    try { return $child.GetValueNames() -contains $Name } finally { $child.Dispose() }
}

function Get-ComLaunchSidEntries {
    param($Value, [Security.Principal.SecurityIdentifier] $Sid, [switch] $Sddl)

    if ($null -eq $Value) { return @{ State = 'Absent'; Entries = @() } }
    if ($Sddl) {
        if ($Value -isnot [string]) { throw 'Expected an SDDL COM launch restriction descriptor.' }
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Value)
    } else {
        if ($Value -isnot [byte[]]) { throw 'Expected a binary COM launch permission descriptor.' }
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Value, 0)
    }
    $dacl = $descriptor.DiscretionaryAcl
    if ($null -eq $dacl) { return @{ State = 'Null DACL'; Entries = @() } }
    $maskFormats = @(foreach ($ace in $dacl) {
        if ($ace -isnot [Security.AccessControl.KnownAce] -or ($ace.AccessMask -band 1) -ne 1 -or
            ($ace.AccessMask -band (-bnot 0x1f)) -ne 0) {
            'Unsupported'
        } elseif ($ace.AccessMask -eq 1) { 'Legacy' } else { 'Extended' }
    }) | Sort-Object -Unique
    $maskFormat = if ($dacl.Count -eq 0) { 'Empty' }
        elseif (@($maskFormats).Count -eq 1) { $maskFormats }
        else { 'Mixed or unsupported' }
    $entries = @(foreach ($ace in $dacl) {
        if ($ace -is [Security.AccessControl.KnownAce] -and $ace.SecurityIdentifier -eq $Sid) {
            $entry = @{ Type = [string]$ace.AceType; Mask = '0x{0:X8}' -f $ace.AccessMask }
            if ($maskFormat -ceq 'Extended') {
                $entry.Rights = @(
                    if ($ace.AccessMask -band 0x02) { 'Local launch' }
                    if ($ace.AccessMask -band 0x04) { 'Remote launch' }
                    if ($ace.AccessMask -band 0x08) { 'Local activation' }
                    if ($ace.AccessMask -band 0x10) { 'Remote activation' }
                )
            }
            $entry
        }
    })
    @{ State = 'Present'; MaskFormat = $maskFormat; Entries = $entries }
}

function Get-MachineAppComRegistrations {
    param([string] $Extension, [string[]] $ProgIds, [Security.Principal.SecurityIdentifier] $LaunchSid,
        [string] $HelperExecutableName, [Guid[]] $ClassIds)

    $views = if ([Environment]::Is64BitOperatingSystem) { 'Registry64', 'Registry32' } else { 'Default' }
    $guidPattern = '\A\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\z'
    $result = [ordered]@{ Complete = $true; Registrations = @(); Issues = @() }
    if ($LaunchSid) { $result.MachineLaunchPolicy = @() }
    if ($ClassIds) { $result.UnregisteredClassIds = @() }
    $registrations = [Collections.Generic.List[object]]::new()
    foreach ($view in $views) {
        $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            if ($LaunchSid) {
                $policyRestriction = $null
                $dcomPolicy = $machine.OpenSubKey('Software\Policies\Microsoft\Windows NT\DCOM')
                if ($dcomPolicy) {
                    try {
                        $policyRestriction = $dcomPolicy.GetValue('MachineLaunchRestriction', $null,
                            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($null -ne $policyRestriction -and $dcomPolicy.GetValueKind('MachineLaunchRestriction') -ne 'String') {
                            throw 'Expected a REG_SZ Group Policy COM launch restriction.'
                        }
                    } finally { $dcomPolicy.Dispose() }
                }
                $ole = $machine.OpenSubKey('Software\Microsoft\Ole')
                try {
                    $restriction = $null
                    $default = $null
                    if ($ole) {
                        $restriction = $ole.GetValue('MachineLaunchRestriction')
                        $default = $ole.GetValue('DefaultLaunchPermission')
                    }
                    $restrictionSource = if ($null -ne $policyRestriction) { 'Group Policy' }
                        elseif ($null -ne $restriction) { 'OLE' } else { 'System default' }
                    $candidate = if ($null -ne $policyRestriction) {
                        @{ State = 'Existing policy override' }
                    } elseif ($null -eq $restriction) {
                        @{ State = 'No explicit machine baseline' }
                    } else {
                        try {
                            @{
                                State = 'Review only'
                                Sddl = New-MexasafeComLaunchRestriction -Baseline $restriction -CompanionSid $LaunchSid
                            }
                        } catch {
                            @{ State = 'Unsupported baseline'; Detail = $_.Exception.Message }
                        }
                    }
                    $result.MachineLaunchPolicy += @{
                        RegistryView = $view
                        MachineLaunchRestrictionSource = $restrictionSource
                        GroupPolicyLaunchRestriction = Get-ComLaunchSidEntries -Value $policyRestriction -Sid $LaunchSid -Sddl
                        MachineLaunchRestriction = Get-ComLaunchSidEntries -Value $restriction -Sid $LaunchSid
                        DefaultLaunchPermission = Get-ComLaunchSidEntries -Value $default -Sid $LaunchSid
                        CompanionLaunchPolicyCandidate = $candidate
                    }
                } finally { if ($ole) { $ole.Dispose() } }
            }
            $classes = $machine.OpenSubKey('Software\Classes')
            if ($null -eq $classes) { continue }
            try {
                $progId = if ($Extension) { Read-AppClassValue $classes $Extension } else { $null }
                $validProgId = $progId -match '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z'
                $links = @(
                    foreach ($selectedProgId in $ProgIds) {
                        try {
                            $id = Read-AppClassValue $classes "$selectedProgId\CLSID" -StrictString
                            @{ Role = 'Requested COM class'; ProgId = $selectedProgId; ClassId = $id }
                        } catch {
                            $result.Complete = $false
                            $result.Issues += "${view} ($selectedProgId): $($_.Exception.Message)"
                        }
                    }
                    foreach ($selectedClassId in $ClassIds) {
                        $id = $selectedClassId.ToString('B')
                        try {
                            $key = $classes.OpenSubKey("CLSID\$id")
                            if (!$key) {
                                $result.UnregisteredClassIds += @{ RegistryView = $view; ClassId = $id }
                                continue
                            }
                            $key.Dispose()
                            @{ Role = 'Requested COM class'; ProgId = $null; ClassId = $id; DirectClassId = $true }
                        } catch {
                            $result.Complete = $false
                            $result.Issues += "${view} ($id): $($_.Exception.Message)"
                        }
                    }
                    if ($validProgId) {
                        @{ Role = 'File type class'; ClassId = (Read-AppClassValue $classes "$progId\CLSID") }
                        @{ Role = 'Open delegate'; ClassId = (Read-AppClassValue $classes "$progId\shell\open\command" 'DelegateExecute') }
                        @{ Role = 'Open drop target'; ClassId = (Read-AppClassValue $classes "$progId\shell\open\DropTarget" 'CLSID') }
                    }
                    foreach ($type in @(if ($Extension) { $Extension }; if ($validProgId) { $progId })) {
                        $shell = $classes.OpenSubKey("$type\shellex")
                        if ($null -eq $shell) { continue }
                        try {
                            $names = $shell.GetSubKeyNames()
                            if ($names.Count -gt 16) { $result.Complete = $false }
                            foreach ($name in $names | Sort-Object | Select-Object -First 16) {
                                @{ Role = "Shell extension $name"; ClassId = (Read-AppClassValue $shell $name) }
                                $category = $shell.OpenSubKey($name)
                                if ($null -eq $category) { continue }
                                try {
                                    $handlers = $category.GetSubKeyNames()
                                    if ($handlers.Count -gt 16) { $result.Complete = $false }
                                    foreach ($handler in $handlers | Sort-Object | Select-Object -First 16) {
                                        $classId = Read-AppClassValue $category $handler
                                        if (-not $classId) { $classId = $handler }
                                        @{ Role = "Shell extension $name"; ClassId = $classId }
                                    }
                                } finally { $category.Dispose() }
                            }
                        } finally { $shell.Dispose() }
                    }
                )
                $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($link in $links) {
                    $registeredProgId = if ($link.ContainsKey('ProgId')) { $link.ProgId } else { $progId }
                    $explicit = $link.Role -eq 'Requested COM class'
                    $requestedIdentity = if ($registeredProgId) { $registeredProgId } else { $link.ClassId }
                    try {
                        if ($explicit -and $link.ClassId -and $link.ClassId -notmatch $guidPattern) {
                            throw "Invalid CLSID registered for $registeredProgId."
                        }
                        if ($link.ClassId -notmatch $guidPattern -or
                            -not $seen.Add("$($link.Role)/$registeredProgId/$($link.ClassId)")) { continue }
                        $class = "CLSID\$($link.ClassId)"
                        $appId = Read-AppClassValue $classes $class 'AppID' -StrictString:$explicit
                        if ($explicit -and $appId -and $appId -notmatch $guidPattern) {
                            throw "Invalid AppID registered for $requestedIdentity."
                        }
                        $appIdKey = if ($appId -match $guidPattern) { "AppID\$appId" }
                        $appIdValues = @()
                        $runAs = $null
                        $launchPermission = $null
                        if ($appIdKey) {
                            $appKey = $classes.OpenSubKey($appIdKey)
                            if ($appKey) {
                                try {
                                    $appIdValues = $appKey.GetValueNames()
                                    $runAs = $appKey.GetValue('RunAs', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                                    if ($LaunchSid) { $launchPermission = $appKey.GetValue('LaunchPermission') }
                                } finally { $appKey.Dispose() }
                            }
                        }
                        $activationIdentity = if ('RunAs' -notin $appIdValues) {
                            'Unspecified'
                        } elseif ($runAs -is [string] -and $runAs -ieq 'Interactive User') {
                            'Interactive user'
                        } else {
                            'Configured'
                        }
                        $localService = Read-AppClassValue $classes $class 'LocalService'
                        if (!$localService -and $appIdKey) {
                            $localService = Read-AppClassValue $classes $appIdKey 'LocalService'
                        }
                        $hasLocalService = 'LocalService' -in $appIdValues -or
                            (Test-AppClassValueExists $classes $class 'LocalService')
                        $dllSurrogateSettings = @('DllSurrogate', 'DllSurrogateExecutable' | Where-Object { $_ -in $appIdValues })
                        $remoteActivationSettings = @('RemoteServerName', 'ActivateAtStorage' | Where-Object { $_ -in $appIdValues })
                        $localServerKind = $null
                        $registration = [ordered]@{
                            RegistryView = $view; ProgId = $registeredProgId; Role = $link.Role; ClassId = $link.ClassId
                            AppId = $appId
                            LocalServer = Read-AppClassValue $classes "$class\LocalServer32" -StrictString:$explicit `
                                -AllowExpandableString -ValueKind ([ref]$localServerKind)
                            LocalServerRegistryKind = $localServerKind
                            ServerExecutable = Read-AppClassValue $classes "$class\LocalServer32" 'ServerExecutable' -StrictString:$explicit
                            InProcessServer = Read-AppClassValue $classes "$class\InprocServer32"
                            TreatAs = Read-AppClassValue $classes "$class\TreatAs"
                            HasTreatAs = Test-AppClassValueExists $classes "$class\TreatAs"
                            LocalService = $localService
                            HasLocalService = $hasLocalService
                            RunAs = $activationIdentity
                            HasDllSurrogate = $dllSurrogateSettings.Count -gt 0
                            DllSurrogateSettings = $dllSurrogateSettings
                            HasRemoteActivationSetting = $remoteActivationSettings.Count -gt 0
                            RemoteActivationSettings = $remoteActivationSettings
                            HasLaunchPermission = 'LaunchPermission' -in $appIdValues
                        }
                        if ($HelperExecutableName) {
                            $executableAppId = Read-AppClassValue $classes "AppID\$HelperExecutableName" 'AppID' -StrictString
                            if ($executableAppId -and $executableAppId -notmatch $guidPattern) {
                                throw "Invalid AppID registered for $HelperExecutableName."
                            }
                            $registration.HasExecutableAppActivationOverride = $false
                            $registration.ExecutableAppActivationSettings = @()
                            if ($executableAppId) {
                                $executableApp = $classes.OpenSubKey("AppID\$executableAppId")
                                if ($executableApp) {
                                    try {
                                        $names = $executableApp.GetValueNames()
                                        $registration.ExecutableAppActivationSettings = @(
                                            'RunAs', 'LocalService', 'DllSurrogate', 'DllSurrogateExecutable',
                                            'RemoteServerName', 'ActivateAtStorage' | Where-Object { $_ -in $names }
                                        )
                                        $registration.HasExecutableAppActivationOverride =
                                            $registration.ExecutableAppActivationSettings.Count -gt 0
                                    } finally { $executableApp.Dispose() }
                                }
                            }
                        }
                        if ($LaunchSid) {
                            $registration.LaunchPermission = Get-ComLaunchSidEntries -Value $launchPermission -Sid $LaunchSid
                        }
                        $registrations.Add($registration)
                    } catch {
                        $result.Complete = $false
                        $result.Issues += "${view} ($requestedIdentity): $($_.Exception.Message)"
                    }
                }
            } finally { $classes.Dispose() }
        } catch {
            $result.Complete = $false
            $result.Issues += "${view}: $($_.Exception.Message)"
        } finally { $machine.Dispose() }
    }
    $result.Registrations = $registrations.ToArray()
    return $result
}

function Get-MachineOpenAnalysis {
    param([string] $Extension, [string] $Executable)

    $classes = [Microsoft.Win32.Registry]::LocalMachine
    $type = $classes.OpenSubKey("Software\Classes\$Extension")
    $result = [ordered]@{ Extension = $Extension; ProgId = $null; Handlers = @();
        ComInventory = Get-MachineAppComRegistrations $Extension; OpenRows = @(); Review = $null }
    if ($null -eq $type) { return $result }
    try { $progId = $type.GetValue('') } finally { $type.Dispose() }
    if ($progId -isnot [string] -or $progId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z') {
        $result.Review = 'No direct machine-wide ProgID was found.'
        return $result
    }
    $result.ProgId = $progId
    $handlers = $classes.OpenSubKey("Software\Classes\$progId\shellex")
    if ($null -ne $handlers) {
        try { $result.Handlers = @($handlers.GetSubKeyNames() | Sort-Object) }
        finally { $handlers.Dispose() }
    }
    $open = $classes.OpenSubKey("Software\Classes\$progId\shell\open")
    if ($null -ne $open) {
        try {
            $result.Handlers += @($open.GetSubKeyNames() | Where-Object { $_ -in @('ddeexec', 'DropTarget') })
            $command = $open.OpenSubKey('command')
            if ($null -ne $command) {
                try {
                    if ($command.GetValueNames() -contains 'DelegateExecute') { $result.Handlers += 'DelegateExecute' }
                } finally { $command.Dispose() }
            }
        } finally { $open.Dispose() }
    }
    try {
        $command = Get-MachineOpenCommand -ProgId $progId
        $result.OpenRows = @(ConvertTo-ApplicationOpenRows -Command $command -Executable $Executable -Profile '@profile@' -LeadingArguments 0)
    } catch { $result.Review = $_.Exception.Message }
    return $result
}

function Get-LocalComServerCommand {
    param($Registration)

    $command = $Registration.LocalServer.Trim()
    if ($Registration['LocalServerRegistryKind'] -cne 'ExpandString' -or !$command.Contains('%')) {
        return $command
    }
    if (-not ('Mexasafe.NativeComEnvironment' -as [type])) {
        Add-Type -Namespace Mexasafe -Name NativeComEnvironment -MemberDefinition @'
[DllImport("userenv.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool ExpandEnvironmentStringsForUserW(
    IntPtr token, string source, System.Text.StringBuilder destination, uint capacity);
[DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetSystemWindowsDirectoryW(System.Text.StringBuilder path, uint capacity);
'@
    }
    $output = [Text.StringBuilder]::new(8193)
    # The calling shell can supply a different SystemRoot to the Windows expansion API.
    if ($command -match '%(?:SystemRoot|windir)%') {
        $length = [Mexasafe.NativeComEnvironment]::GetSystemWindowsDirectoryW($output, [uint32]$output.Capacity)
        if (!$length -or $length -ge $output.Capacity) {
            throw 'Windows did not return the shared system Windows directory.'
        }
        $windowsDirectory = $output.ToString()
        $command = [regex]::Replace($command, '(?i)%(?:SystemRoot|windir)%',
            [Text.RegularExpressions.MatchEvaluator]{ param($match) $windowsDirectory })
        $null = $output.Clear()
    }
    if ($command.Contains('%')) {
        if (![Mexasafe.NativeComEnvironment]::ExpandEnvironmentStringsForUserW(
            [IntPtr]::Zero, $command, $output, [uint32]$output.Capacity)) {
            $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            throw [ComponentModel.Win32Exception]::new($code, 'Windows could not expand the local COM server command.')
        }
        $command = $output.ToString()
    }
    if (!$command -or $command.Length -gt 8192 -or $command -match '[%\p{Cc}]') {
        throw 'The local COM server command contains an unresolved or invalid environment value.'
    }
    return $command
}

function Get-LocalComActivationConflicts {
    param([object[]] $Registrations, [string] $Executable)

    foreach ($registration in $Registrations) {
        $settings = [ordered]@{}
        if (!$registration.LocalServer) {
            $settings.LocalServer32 = if ($registration['InProcessServer']) {
                'The class registers an in-process server without a LocalServer32 command'
            } else { 'The class has no LocalServer32 command' }
        }
        if ($registration.HasTreatAs) { $settings.TreatAs = 'TreatAs redirects class activation' }
        if ($registration.HasLocalService) { $settings.LocalService = 'LocalService selects a Windows service' }
        if ($registration.RunAs -cne 'Unspecified') {
            $settings.RunAs = if ($registration.RunAs -ceq 'Interactive user') {
                'The class AppID RunAs setting selects the interactive user'
            } else { 'The class AppID RunAs setting selects a configured identity' }
        }
        if ($registration.HasDllSurrogate) {
            $names = @($registration['DllSurrogateSettings'] | Where-Object { $_ })
            $settings.DllSurrogate = if ($names.Count) { "The class AppID sets $($names -join ', ')" }
                else { 'The class AppID sets DllSurrogate or DllSurrogateExecutable' }
        }
        if ($registration.HasRemoteActivationSetting) {
            $names = @($registration['RemoteActivationSettings'] | Where-Object { $_ })
            $settings.RemoteActivation = if ($names.Count) { "The class AppID sets $($names -join ', ')" }
                else { 'The class AppID sets RemoteServerName or ActivateAtStorage' }
        }
        if ($registration['HasExecutableAppActivationOverride']) {
            $names = @($registration['ExecutableAppActivationSettings'] | Where-Object { $_ })
            $settings.ExecutableAppID = if ($names.Count) {
                "The executable AppID sets $($names -join ', ')"
            } else { 'The executable AppID overrides the activation route' }
        }
        if ($Executable -and $registration.ServerExecutable -and $registration.ServerExecutable -ine $Executable) {
            $settings.ServerExecutable = 'ServerExecutable differs from the reviewed executable'
        }
        foreach ($setting in $settings.Keys) {
            [ordered]@{RegistryView = $registration.RegistryView; Setting = $setting; Detail = $settings[$setting]}
        }
    }
}

function Read-LocalComHelperArguments {
    param($Registration, [string] $Executable, [string] $ComId)

    $conflicts = @(Get-LocalComActivationConflicts -Registrations @($Registration) -Executable $Executable)
    if ($conflicts.Count) {
        throw "$ComId has a conflicting local server or activation setting in $($Registration.RegistryView). $($conflicts.Detail -join '. ')."
    }
    $command = (Get-LocalComServerCommand $Registration).Trim()
    # An exact path identifies a broker-started image without interpreting arguments.
    if ($command -ieq $Executable) { return }
    if (-not $Registration.ServerExecutable -and ($Executable.Contains(' ') -or $command.StartsWith('"'))) {
        $quotedPath = '"' + $Executable + '"'
        if ($command -ine $quotedPath -and
            -not $command.StartsWith($quotedPath + ' ', [StringComparison]::OrdinalIgnoreCase)) {
            throw "The local server executable for $ComId is ambiguous in $($Registration.RegistryView)."
        }
    }
    $registered = @(ConvertFrom-RegisteredAppCommand $command)
    if ($registered[0] -ine $Executable) {
        throw "The local server command for $ComId differs from the reviewed helper profile."
    }
    $registered | Select-Object -Skip 1
}

function Get-ObservedComHelperReview {
    param([Guid[]] $ClassIds, $Inventory)

    foreach ($classId in $ClassIds) {
        $id = $classId.ToString('B')
        $review = [ordered]@{ ClassId = $id; Executable = $null; Arguments = @(); RegistryViews = @();
            PublisherSha256 = $null; State = 'Requires investigation'; Detail = $null; ActivationConflicts = @() }
        try {
            $registrations = @($Inventory.Registrations | Where-Object ClassId -ieq $id)
            if (!$registrations.Count) { throw 'The class was not resolved in the machine inventory.' }
            $review.ActivationConflicts = @(Get-LocalComActivationConflicts -Registrations $registrations)
            if ($review.ActivationConflicts.Count) { throw 'The machine registration has conflicting activation settings.' }
            $first = $registrations[0]
            $command = (Get-LocalComServerCommand $first).Trim()
            $path = if ($first.ServerExecutable) { $first.ServerExecutable } elseif ($command -match '\A[A-Z]:\\[^"\p{Cc}]*\.exe\z') {
                $command
            } else { @(ConvertFrom-RegisteredAppCommand $command)[0] }
            if ($path -notmatch '\A[A-Z]:\\[^"\p{Cc}]*\.exe\z' -or
                [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path)).DriveType -ne [IO.DriveType]::Fixed) {
                throw 'The local server must identify a fixed executable on a local drive.'
            }
            $image = Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($image -isnot [IO.FileInfo] -or $image.FullName -ine $path -or
                ($image.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'The local server must identify the exact installed executable.'
            }
            $verified = Get-MachineAppComRegistrations -ClassIds @($classId) -HelperExecutableName $image.Name
            if (!$verified.Complete -or !$verified.Registrations.Count) {
                throw 'Machine COM registration could not be verified for the executable.'
            }
            $review.ActivationConflicts = @(Get-LocalComActivationConflicts -Registrations $verified.Registrations -Executable $image.FullName)
            if ($review.ActivationConflicts.Count) { throw 'The executable has conflicting COM activation settings.' }
            $arguments = @(Read-LocalComHelperArguments $verified.Registrations[0] $image.FullName $id)
            if ($arguments.Count -gt 16 -or
                @($arguments | Where-Object { !$_.Length -or $_.Length -gt 256 }).Count) {
                throw 'The local server command contains arguments that require manual profile review.'
            }
            foreach ($registration in $verified.Registrations | Select-Object -Skip 1) {
                $other = @(Read-LocalComHelperArguments $registration $image.FullName $id)
                if ($other.Count -ne $arguments.Count) {
                    throw 'The local server arguments differ across registry views.'
                }
                for ($index = 0; $index -lt $arguments.Count; $index++) {
                    if ($other[$index] -cne $arguments[$index]) {
                        throw 'The local server arguments differ across registry views.'
                    }
                }
            }
            Assert-ProtectedReleaseDirectory $image.Directory
            $signature = Get-AuthenticodeSignature -LiteralPath $image.FullName
            if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate) {
                throw 'The local server requires a valid publisher signature.'
            }
            [string] $publisher = Get-ReleaseCertificateSha256 $signature.SignerCertificate
            if ($publisher -notmatch '\A(?!0{64}\z)[0-9a-f]{64}\z') {
                throw 'The local server publisher identity could not be verified.'
            }
            $review.Executable = $image.FullName
            $review.Arguments = $arguments
            $review.RegistryViews = @($verified.Registrations | ForEach-Object { $_.RegistryView })
            $review.PublisherSha256 = $publisher.ToLowerInvariant()
            $review.State = 'Review signed companion helper'
        } catch { $review.Detail = $_.Exception.Message }
        $review
    }
}

function Get-WorkspaceAppHelperRows {
    param([string] $Policy, [string] $Profile, [string] $Access, [string] $Isolation,
        [string[]] $ScopeRows, [string[]] $OnDemand, [string[]] $LocalCom,
        [string] $Successor, [string] $Provider)

    $policyRows = $Policy -split '\r?\n'
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $selections = @(@($Successor; $OnDemand; $LocalCom) | Where-Object { $_ })
    if ($selections.Count -gt 16) { throw 'Select at most sixteen workspace helper profiles.' }
    foreach ($selection in $selections) {
        $helper, $comId = $selection -split '/', 2
        $helper = $helper.ToLowerInvariant()
        if ($helper -ceq $Profile -or -not $seen.Add($helper)) {
            throw 'Select each workspace helper profile once and use a different profile for the parent.'
        }
        $entry = @($policyRows -imatch "^document-profile`t$helper`t")
        if ($entry.Count -ne 1) { throw "The base policy does not contain one reviewed profile for helper $helper." }
        $fields = $entry[0].Split([char]9)
        if ($fields.Count -ne 8 -or $fields[7] -cne 'broker-named-workspace-v1' -or
            $fields[5] -notmatch '\A(?!0{64}\z)[0-9a-f]{64}\z' -or
            $fields[6] -cnotin @($Access, 'view-edit') -or
            $policyRows -inotcontains "document-profile-identity`t$helper`tcompanion") {
            throw "Helper $helper must be a signed companion profile for the requested access mode."
        }
        $helperIsolation = if ($policyRows -icontains "document-profile-isolation`t$helper`tcontained") { 'contained' } else { 'strict' }
        if ($helperIsolation -cne $Isolation) { throw "Helper $helper must use the same isolation level as the parent profile." }
        $overlap = @($ScopeRows | Where-Object {
            $policyRows -icontains $_.Replace("`t$Profile`t", "`t$helper`t")
        })
        $isSuccessor = $Successor -and $selection -ieq $Successor
        if ($isSuccessor -and $overlap.Count -ne $ScopeRows.Count) {
            throw "Successor $helper must cover every protected folder scope and key generation of the launcher."
        }
        if ($overlap.Count -eq 0) { throw "Helper $helper requires a common protected folder scope." }
        if ($isSuccessor -and $Provider) {
            $providers = @($policyRows -imatch "^document-profile-workspace-provider`t$helper`t")
            if ($providers.Count -gt 1 -or ($providers.Count -eq 1 -and
                $providers[0] -ine "document-profile-workspace-provider`t$helper`t$Provider")) {
                throw "Successor $helper and the launcher must use compatible workspace providers."
            }
        }
        if ($policyRows -imatch "^document-profile-dependency`t$helper`t.*`t(?:required-at-open|required-through-session)$") {
            throw "Helper $helper requires module checks that shared workspace admission cannot perform."
        }

        $executable = Get-Item -LiteralPath $fields[3] -Force
        if ($executable -isnot [IO.FileInfo] -or $executable.Extension -ine '.exe' -or
            ($executable.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Select the exact installed workspace helper executable for profile $helper."
        }
        Assert-ProtectedReleaseDirectory $executable.Directory
        $signature = Get-AuthenticodeSignature -LiteralPath $executable.FullName
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
            (Get-ReleaseCertificateSha256 $signature.SignerCertificate) -ine $fields[5]) {
            throw "The workspace helper's current publisher differs from profile $helper."
        }
        if ($isSuccessor) {
            "document-profile-workspace-app-helper`t$Profile`t$helper`tlauncher-successor"
            continue
        }
        if (-not $comId) {
            "document-profile-workspace-app-helper`t$Profile`t$helper"
            continue
        }
        $fixed = @($policyRows -imatch "^document-profile-arg`t$helper`t" | ForEach-Object {
            ($_ -split '\t', 3)[2]
        })
        $lookup = if ($comId.StartsWith('{')) { @{ ClassIds = @([Guid]$comId) } }
            else { @{ ProgIds = @($comId) } }
        $inventory = Get-MachineAppComRegistrations @lookup -HelperExecutableName $executable.Name
        if (-not $inventory.Complete) {
            throw "Machine COM registration review failed for $comId. $($inventory.Issues -join ' ')"
        }
        if ($inventory.Registrations.Count -eq 0) {
            throw "No complete machine COM registration was found for $comId."
        }
        foreach ($registration in $inventory.Registrations) {
            $arguments = @(Read-LocalComHelperArguments $registration $executable.FullName $comId)
            if ($arguments.Count -ne $fixed.Count) {
                throw "The local server command for $comId differs from the reviewed helper profile."
            }
            for ($index = 0; $index -lt $fixed.Count; $index++) {
                if ($arguments[$index] -cne $fixed[$index]) {
                    throw "The local server arguments for $comId differ from the reviewed helper profile."
                }
            }
        }
        "document-profile-workspace-app-helper`t$Profile`t$helper`tlocal-com-server`t$comId"
    }
}

function Get-AppComponentKind {
    param([System.IO.FileInfo] $File, [switch] $RequirePeHeader)

    if (-not $RequirePeHeader) {
        if ($File.Extension -in @('.exe', '.com')) { return 'Executable' }
        if ($File.Extension -ieq '.dll') { return 'Module' }
        if ($File.Extension -in @('.ps1', '.vbs', '.js', '.cmd', '.bat', '.wsf')) { return 'Script' }
    }
    if ($File.Length -lt 90) { return }

    # Windows can load PE modules whose names do not end in .dll.
    $stream = [IO.File]::Open($File.FullName, 'Open', 'Read', 'Read')
    try {
        $reader = [IO.BinaryReader]::new($stream)
        if ($reader.ReadUInt16() -ne 0x5a4d) { return }
        $stream.Position = 60
        $offset = $reader.ReadInt32()
        if ($offset -lt 64 -or $offset -gt ($stream.Length - 26)) { return }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x00004550) { return }
        $stream.Position = $offset + 22L
        $flags = $reader.ReadUInt16()
        if ($reader.ReadUInt16() -notin @(0x010b, 0x020b)) { return }
        if ($flags -band 0x2000) { return 'Module' }
        if ($flags -band 0x0002) { return 'Executable' }
    } finally { $stream.Dispose() }
}

function Get-BoundedAppInventory {
    param([System.IO.DirectoryInfo] $Directory)

    $queue = [Collections.Generic.Queue[System.IO.DirectoryInfo]]::new()
    $queue.Enqueue($Directory)
    $seen = 0
    $complete = $true
    $files = [Collections.Generic.List[object]]::new()
    while ($queue.Count -gt 0 -and $seen -lt 4096) {
        $current = $queue.Dequeue()
        try {
            foreach ($item in $current.EnumerateFileSystemInfos()) {
                if ($seen -ge 4096) { $complete = $false; break }
                $seen++
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    $complete = $false
                } elseif ($item -is [System.IO.DirectoryInfo]) {
                    $queue.Enqueue($item)
                } else {
                    try { $kind = Get-AppComponentKind $item }
                    catch [System.IO.IOException] { $complete = $false; continue }
                    catch [System.UnauthorizedAccessException] { $complete = $false; continue }
                    if ($kind) {
                        $files.Add([ordered]@{
                            RelativePath = $item.FullName.Substring($Directory.FullName.Length + 1)
                            Kind = $kind
                        })
                    }
                }
            }
        } catch [System.IO.IOException] { $complete = $false }
        catch [System.UnauthorizedAccessException] { $complete = $false }
    }
    return [ordered]@{ Complete = $complete -and $queue.Count -eq 0; EntriesVisited = $seen; Components = $files.ToArray() }
}

function Get-AppServiceInventory {
    param([string] $Root)

    $items = [Collections.Generic.List[object]]::new()
    $complete = $true
    try {
        foreach ($service in Get-CimInstance -ClassName Win32_Service -Property Name, StartName, PathName) {
            $path = [Environment]::ExpandEnvironmentVariables([string]$service.PathName).TrimStart().TrimStart('"')
            if ($path.StartsWith("$Root\", [StringComparison]::OrdinalIgnoreCase)) {
                $items.Add([ordered]@{ Name = $service.Name; Account = $service.StartName; Review = 'Check file access under this separate service identity.' })
            }
        }
    } catch { $complete = $false }
    return [ordered]@{ Complete = $complete; Services = $items.ToArray() }
}

function Get-AppUpdateInventory {
    param([string] $Executable)

    $records = [Collections.Generic.List[object]]::new()
    foreach ($location in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        $uninstall = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($location)
        if ($null -eq $uninstall) { continue }
        try {
            foreach ($name in $uninstall.GetSubKeyNames()) {
                $record = $uninstall.OpenSubKey($name)
                if ($null -eq $record) { continue }
                try {
                    $root = [string]$record.GetValue('InstallLocation', '')
                    $root = $root.Trim().TrimEnd('\')
                    if ($root -and $Executable.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase)) {
                        $records.Add([ordered]@{
                            DisplayName = $record.GetValue('DisplayName')
                            DisplayVersion = $record.GetValue('DisplayVersion')
                            WindowsInstaller = $record.GetValue('WindowsInstaller', 0) -eq 1
                        })
                    }
                } finally { $record.Dispose() }
            }
        } finally { $uninstall.Dispose() }
    }
    return $records.ToArray()
}

function Get-ApplicationAnalysis {
    param([string] $Path, [string[]] $Extensions)

    $app = Get-Item -LiteralPath $Path -Force
    if ($app -isnot [IO.FileInfo] -or $app.Extension -ine '.exe' -or ($app.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Select an installed executable file.'
    }
    $protectedInstall = $true
    $findings = [Collections.Generic.List[string]]::new()
    try { Assert-ProtectedReleaseDirectory $app.Directory }
    catch { $protectedInstall = $false; $findings.Add($_.Exception.Message) }
    $image = [IO.File]::Open($app.FullName, 'Open', 'Read', 'Read')
    try {
        $metadata = $app.VersionInfo
        $digest = (Get-FileHash -InputStream $image -Algorithm SHA256).Hash.ToLowerInvariant()
        $signature = Get-AuthenticodeSignature -LiteralPath $app.FullName
        $publisher = if ($signature.Status -eq 'Valid' -and $null -ne $signature.SignerCertificate) {
            (Get-ReleaseCertificateSha256 $signature.SignerCertificate).ToLowerInvariant()
        }
    } finally { $image.Dispose() }
    if (-not $publisher) { $findings.Add('A verified publisher is missing. Review exact digest approval for a named resource separately.') }
    if (-not $Extensions) {
        $types = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("Software\Classes\Applications\$($app.Name)\SupportedTypes")
        if ($null -ne $types) {
            try { $Extensions = @($types.GetValueNames() | Where-Object { $_ -cmatch '\A\.[A-Za-z0-9][A-Za-z0-9._-]{0,30}\z' }) }
            finally { $types.Dispose() }
        }
    }
    $registered = @($Extensions | Sort-Object -Unique | ForEach-Object { Get-MachineOpenAnalysis -Extension $_ -Executable $app.FullName })
    $version = '{0}.{1}.{2}.{3}' -f $metadata.FileMajorPart, $metadata.FileMinorPart, $metadata.FileBuildPart, $metadata.FilePrivatePart
    $product = $metadata.ProductName
    $proposal = if ($protectedInstall -and $publisher -and $product -and $version -ne '0.0.0.0' -and
        $product.Trim() -ceq $product -and $product -notmatch '[\p{Cc}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]' -and [Text.Encoding]::UTF8.GetByteCount($product) -le 255) {
        [ordered]@{
            ProfileId = '@profile@'; PublisherSha256 = $publisher; OriginalDigestSha256 = $digest; Product = $product
            MinimumFileVersion = $version; Installation = $app.DirectoryName
            SuggestedRows = @(
                "document-profile-signed-update`t@profile@`t$product`t$version`t$($app.DirectoryName)"
                "document-profile-network`t@profile@`tno-capabilities"
            )
        }
    }
    return [ordered]@{
        Format = 1
        Executable = $app.FullName
        InstallationProtected = $protectedInstall
        Product = $metadata.ProductName
        OriginalFileName = $metadata.OriginalFilename
        FileVersion = $version
        Sha256 = $digest
        Signature = [string]$signature.Status
        PublisherSha256 = $publisher
        RegisteredOpens = $registered
        Files = Get-BoundedAppInventory $app.Directory
        Services = Get-AppServiceInventory $app.DirectoryName
        UpdateRegistrations = @(Get-AppUpdateInventory $app.FullName)
        ProposedIdentity = $proposal
        Findings = $findings.ToArray()
    }
}

function ConvertFrom-WorkspaceActivity {
    param([string] $Provider, [string] $Summary)

    if ($Provider -cnotin @('winfsp', 'winfsp-loopback', 'winfsp-local', 'dokany')) { return }
    $fields = $Summary -csplit ' '
    $names = @('session', 'root_pid', 'helpers', 'opened', 'created', 'writes', 'resizes', 'renames', 'delete_marks', 'flushes', 'open_denials', 'write_denials', 'other_denials')
    if ($fields.Count -gt $names.Count) { $names += 'data_reads' }
    if ($fields.Count -gt $names.Count) { $names += 'launch_context' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'delivery=*') { $names += 'delivery' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'durable_save=*') { $names += 'durable_save' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'launch_form=*') { $names += 'launch_form' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'app_sha256=*') { $names += 'app_sha256' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'extension_sha256=*') { $names += 'extension_sha256' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'opened_revision=*') { $names += 'opened_revision' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'saved_revision=*') { $names += 'saved_revision' }
    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -clike 'profile_revision=*') { $names += 'profile_revision' }
    if ($fields.Count -gt $names.Count) { $names += 'unsupported' }
    if ($fields.Count -ne $names.Count) { return }
    $record = [ordered]@{
        Provider = if ($Provider -ceq 'dokany') { 'dokany' } else { 'winfsp' }
        WorkspaceProvider = switch -CaseSensitive ($Provider) {
            'winfsp-loopback' { 'winfsp' }
            'winfsp-local' { 'winfsp-local' }
            'dokany' { 'dokany' }
        }
        data_reads = $null
        launch_context = $null
        delivery = $null
        launch_form = $null
        app_sha256 = $null
        extension_sha256 = $null
        opened_revision = $null
        saved_revision = $null
        profile_revision = $null
        durable_save = $null
        unsupported = $null
    }
    for ($index = 0; $index -lt $names.Count; $index++) {
        $name = $names[$index]
        $pair = $fields[$index].Split('=', 2)
        if ($pair.Count -ne 2 -or $pair[0] -cne $name) { return }
        switch ($name) {
            'session' {
                if ($pair[1] -cnotmatch '\A[0-9a-f]{32}\z') { return }
                $record[$name] = $pair[1]
            }
            'helpers' {
                $pids = [Collections.Generic.List[uint32]]::new()
                if ($pair[1]) {
                    foreach ($text in $pair[1].Split(',')) {
                        $pidValue = [uint32]0
                        if (-not [uint32]::TryParse($text, [ref]$pidValue) -or $pidValue -eq 0 -or $pids.Count -eq 8) { return }
                        $pids.Add($pidValue)
                    }
                }
                $record[$name] = $pids.ToArray()
            }
            'launch_context' {
                if ($pair[1] -cnotin @('strict-companion-desktop', 'strict-companion-default',
                    'contained-companion-desktop', 'contained-companion-default',
                    'strict-signed-in', 'contained-signed-in', 'contained-signed-in-desktop', 'fixture')) { return }
                $record[$name] = $pair[1]
            }
            'durable_save' {
                if ($pair[1] -cne 'confirmed') { return }
                $record[$name] = $true
            }
            'delivery' {
                if ($pair[1] -cnotin @('confirmed', 'pending')) { return }
                $record[$name] = $pair[1]
            }
            'profile_revision' {
                if ($record.launch_form -cne 'custom' -or $pair[1] -cnotmatch '\A(?!0{64}\z)[0-9a-f]{64}\z') { return }
                $record[$name] = $pair[1]
            }
            'launch_form' {
                if ($pair[1] -cnotin @('app-directory', 'workspace-file', 'workspace-omit', 'custom')) { return }
                $record[$name] = $pair[1]
            }
            { $_ -cin @('app_sha256', 'extension_sha256', 'opened_revision', 'saved_revision') } {
                if ($pair[1] -cnotmatch '\A(?!0{64}\z)[0-9a-f]{64}\z') { return }
                $record[$name] = $pair[1]
            }
            'unsupported' {
                if ($pair[1] -cnotmatch '\A[0-9a-f]{4}:[0-9a-f]{6}\z') { return }
                $operations, $openFlags = $pair[1].Split(':')
                $mask = [Convert]::ToUInt16($operations, 16)
                if (-not $mask -or ($openFlags -cne '000000' -and ($mask -band 2) -eq 0)) { return }
                # Keep this order in sync with the native workspace callback codes.
                $operationNames = @('Lookup', 'Open', 'Inspect', 'Read', 'Write', 'Resize', 'Rename', 'Delete',
                    'Flush', 'Close', 'List', 'Cleanup', 'ReadSecurity', 'PreserveMetadata', 'CheckRoot', 'SetBasicInfo')
                $optionMask = [Convert]::ToUInt32($openFlags, 16)
                $optionNames = [ordered]@{
                    FILE_WRITE_THROUGH = 0x2
                    FILE_NO_EA_KNOWLEDGE = 0x200
                    FILE_OPEN_BY_FILE_ID = 0x2000
                    FILE_OPEN_REQUIRING_OPLOCK = 0x10000
                    FILE_DISALLOW_EXCLUSIVE = 0x20000
                    FILE_SESSION_AWARE = 0x40000
                    FILE_RESERVE_OPFILTER = 0x100000
                }
                $record[$name] = [ordered]@{
                    Operations = @(for ($bit = 0; $bit -lt $operationNames.Count; $bit++) {
                        if ($mask -band (1 -shl $bit)) { $operationNames[$bit] }
                    })
                    OpenOptionMask = "0x$openFlags"
                    OpenOptions = @($optionNames.GetEnumerator() | Where-Object { $optionMask -band $_.Value } |
                        ForEach-Object { $_.Key })
                }
            }
            default {
                $value = [uint32]0
                if (-not [uint32]::TryParse($pair[1], [ref]$value) -or ($name -ceq 'root_pid' -and $value -eq 0)) { return }
                $record[$name] = $value
            }
        }
    }
    return $record
}

function Get-WorkspaceActivityAnalysis {
    param([string] $Profile, [DateTime] $Start, [DateTime] $End, [string] $ExecutableSha256, [string[]] $FileExtension)

    $result = [ordered]@{ ProfileId = $Profile; Sessions = @(); ProviderCandidates = @(); LaunchFailures = @();
        ProfileAvailabilityFailures = @(); DroppedProfileAvailabilityFailures = 0;
        UnavailableHelpers = @(); ConfirmedSuccessorTransfers = @(); DeliveryTimeouts = @(); DeliveryDiagnostics = @();
        ResourceProvenance = @(); ResourceProvenanceComplete = $true;
        ResourceRequirements = @(); ResourceRequirementsComplete = $true;
        ResourceRequirementsObservation = 'Authenticated metadata for visited directories; not a complete inventory or future-growth estimate.';
        StartedHelpers = @(); DroppedStartedHelpers = 0;
        EnrolledProcesses = @(); DroppedEnrolledProcesses = 0;
        Status = 'No matching closed workspace' }
    $records = [Collections.Generic.List[object]]::new()
    $failures = [Collections.Generic.List[object]]::new()
    $profileAvailabilityFailures = [Collections.Generic.List[object]]::new()
    $unavailableHelpers = [Collections.Generic.List[object]]::new()
    $successorTransfers = [Collections.Generic.List[object]]::new()
    $deliveryTimeouts = [Collections.Generic.List[object]]::new()
    $deliveryDiagnostics = [Collections.Generic.List[object]]::new()
    $resourceProvenance = [Collections.Generic.List[object]]::new()
    $resourceRequirements = [Collections.Generic.List[object]]::new()
    $startedHelpers = [Collections.Generic.List[object]]::new()
    $enrolledProcesses = [Collections.Generic.List[object]]::new()
    # Windows PowerShell's hashtable time filters can drop events in the last partial second.
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $first = $Start.ToUniversalTime().ToString('o', $culture)
    $last = $End.ToUniversalTime().ToString('o', $culture)
    $query = "*[System[(EventID=4201 or EventID=4204 or EventID=4205 or EventID=4207 or EventID=4208 or EventID=4209 or EventID=4210 or EventID=4211 or EventID=4212 or EventID=4213) and TimeCreated[@SystemTime >= '$first' and @SystemTime <= '$last']]]"
    try {
        Get-WinEvent -LogName Application -FilterXPath $query -ErrorAction Stop | ForEach-Object {
            if ($_.ProviderName -ceq 'MexasafeApplications' -and $_.Properties.Count -eq 3 -and $_.Properties[0].Value -ieq $Profile) {
                if ($_.Id -eq 4201) {
                    $reason = $_.Properties[2].Value
                    if ($_.Properties[1].Value -cne 'unavailable' -or $reason -cnotin @(
                        'verification-failed', 'profile-incomplete', 'image-missing', 'image-changed',
                        'image-unverified', 'publisher-unverified', 'dependency-unverified',
                        'workspace-unavailable', 'workspace-storage-full', 'profile-missing',
                        'policy-unavailable', 'review-mismatch'
                    )) { return }
                    if ($profileAvailabilityFailures.Count -ge 128) { $result.DroppedProfileAvailabilityFailures++; return }
                    $profileAvailabilityFailures.Add([ordered]@{
                        RecordId = $_.RecordId; TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o'); Reason = $reason
                    })
                } elseif ($_.Id -in @(4204, 4211)) {
                    $session = $null
                    $stage = $_.Properties[1].Value
                    $status = $_.Properties[2].Value
                    if ($_.Id -eq 4211) {
                        if ($stage -cnotmatch '\A(?!0{32}\z)[0-9a-f]{32}\z' -or
                            $status -cnotmatch ('\A(workspace-(?:interactive-session-lost|runtime-lease-lost|required-module-unavailable|stopped-before-delivery)' +
                                '|application-exited-(?:before-delivery|with-verified-successor)' +
                                '|workspace-helper-(?:exited|status)|helper-resume|companion-com-readiness(?:-start)?' +
                                '|launcher-successor-(?:admission-failed|confirmation-timed-out|confirmation-failed|revalidation-failed|companion-lease-lost))' +
                                ' (0x[0-9a-f]{8}|unavailable)\z')) { return }
                        $session = $stage
                        $stage, $status = $Matches[1], $Matches[2]
                    }
                    if ($stage -cmatch '\A[a-z][a-z0-9-]{0,79}\z' -and $status -cmatch '\A(?:0x[0-9a-f]{8}|unavailable)\z') {
                        $failure = [ordered]@{
                            RecordId = $_.RecordId
                            TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                            Stage = $stage
                            Status = $status
                        }
                        if ($session) { $failure.Session = $session }
                        if ($status -ceq '0xc0000142' -and ($session -or $stage -ceq 'application-exited-before-delivery')) {
                            $failure.StatusName = 'STATUS_DLL_INIT_FAILED'
                        }
                        if ($stage -ceq 'document-delivery-timed-out') {
                            $failure.Summary = 'The broker did not confirm initial protected file delivery before the deadline.'
                        } elseif ($stage -ceq 'application-exited-before-delivery' -and $status -ceq '0xc0000142') {
                            $failure.Summary = 'Windows could not initialize an application DLL before protected file delivery.'
                        } elseif ($stage -ceq 'application-exited-before-delivery' -and $status -ceq '0x00000000') {
                            $failure.Summary = 'The application exited with code 0 before protected file delivery.'
                        } elseif ($stage -ceq 'application-exited-with-verified-successor' -and $status -ceq '0x00000000') {
                            $failure.Summary = 'The launcher exited with code 0 before delivery while its reviewed successor was active in the workspace job.'
                        } elseif ($stage -ceq 'launcher-successor-admission-failed') {
                            $failure.Summary = 'The broker could not verify a live process for the reviewed successor in the original workspace job.'
                        } elseif ($stage -ceq 'launcher-successor-confirmation-timed-out') {
                            $failure.Summary = 'The companion runtime did not confirm the reviewed successor before the handoff deadline.'
                        } elseif ($stage -ceq 'launcher-successor-confirmation-failed') {
                            $failure.Summary = 'Confirmation of the reviewed successor on the original companion lease failed.'
                        } elseif ($stage -ceq 'launcher-successor-revalidation-failed') {
                            $failure.Summary = 'The broker could not revalidate the confirmed successor before transferring protected access.'
                        } elseif ($stage -ceq 'launcher-successor-companion-lease-lost') {
                            $failure.Summary = 'The original companion lease ended while confirmation of the reviewed successor was pending.'
                        } elseif ($stage -ceq 'companion-com-readiness-start') {
                            $failure.Summary = 'The broker could not start the reviewed COM class readiness check in the protected workspace job.'
                        } elseif ($stage -ceq 'companion-com-readiness') {
                            $failure.Summary = 'The broker kept the application suspended because the reviewed COM class readiness check failed.'
                        } elseif ($stage -ceq 'workspace-interactive-session-lost') {
                            $failure.Summary = 'The broker could no longer verify the original Windows session as active and unlocked.'
                        } elseif ($stage -ceq 'workspace-runtime-lease-lost') {
                            $failure.Summary = 'The broker could no longer verify the authenticated workspace runtime lease.'
                        } elseif ($stage -ceq 'workspace-required-module-unavailable') {
                            $failure.Summary = 'The broker could no longer verify a required application module.'
                        } elseif ($stage -ceq 'signed-in-workspace-lease') {
                            $failure.Summary = 'The broker could not obtain an authenticated workspace lease for the signed-in operator and app review.'
                        } elseif ($stage -ceq 'signed-in-workspace-target') {
                            $failure.Summary = 'The runtime did not confirm the authorized file and local workspace target.'
                        } elseif ($stage -ceq 'signed-in-desktop-prepare') {
                            $failure.Summary = 'The runtime did not confirm protected desktop readiness.'
                        } elseif ($stage -ceq 'signed-in-workspace-launch') {
                            $failure.Summary = 'The runtime did not return verified suspended process and thread handles for the reviewed app.'
                        } elseif ($stage -ceq 'signed-in-desktop-switch') {
                            $failure.Summary = 'The runtime did not confirm that the protected desktop took Windows input.'
                        } elseif ($stage -ceq 'workspace-desktop-hooks-require-protected-desktop') {
                            $failure.Summary = 'This reviewed profile requires a protected signed-in workspace desktop for its app hooks.'
                        } elseif ($stage -clike 'companion-com-*') {
                            $failure.Summary = switch -CaseSensitive ($stage) {
                                'companion-com-package' { 'The runtime could not identify the suspended helper package.' }
                                'companion-com-registration' { 'The runtime could not verify the reviewed COM class and effective server registration.' }
                                'companion-com-appid' { 'The runtime could not preserve the existing class AppID settings.' }
                                'companion-com-launch-permission' { 'The runtime could not derive a package-scoped COM launch permission.' }
                                'companion-com-journal' { 'The runtime could not establish ownership of the COM activation lease.' }
                                'companion-com-publication' { 'The runtime could not publish the temporary AppID and class binding.' }
                                'companion-com-readback' { 'The runtime could not verify the published COM registration and permissions.' }
                                default { 'The runtime could not prepare the COM activation lease.' }
                            }
                            $statusName = switch -CaseSensitive ($status) {
                                '0x00000002' { 'ERROR_FILE_NOT_FOUND' }
                                '0x00000005' { 'ERROR_ACCESS_DENIED' }
                                '0x0000000d' { 'ERROR_INVALID_DATA' }
                                '0x00000032' { 'ERROR_NOT_SUPPORTED' }
                                '0x000000aa' { 'ERROR_BUSY' }
                                '0x000000b7' { 'ERROR_ALREADY_EXISTS' }
                            }
                            if ($statusName) { $failure.StatusName = $statusName }
                        } elseif ($stage -ceq 'companion-runtime' -and $status -ceq '0x0000006d') {
                            $failure.StatusName = 'ERROR_BROKEN_PIPE'
                            $failure.Summary = 'The companion pipe closed before launch completed. An earlier launch event can identify the failed operation.'
                        } elseif ($stage -ceq 'process-creation' -and $status -ceq '0x0000026f') {
                            $failure.StatusName = 'ERROR_ILLEGAL_DLL_RELOCATION'
                            $failure.Summary = 'Windows could not start the application because a DLL occupied an address range reserved for a system DLL.'
                        }
                        $failures.Add($failure)
                    }
                } elseif ($_.Id -eq 4205 -and $_.Properties[1].Value -ceq 'resource-requirements') {
                    $limit = [uint32]0; $observed = [uint64]0
                    if ($resourceRequirements.Count -ge 128 -or $_.Properties[2].Value -cnotmatch
                        ('\Asession=((?!0{32} )[0-9a-f]{32}) workspace_provider=(winfsp-local|winfsp-loopback|dokany)' +
                         ' stream_limit=([0-9]{1,10}) observed_file_bytes=([0-9]{1,20})\z') -or
                        ![uint32]::TryParse($Matches[3], [ref]$limit) -or $limit -eq 0 -or $limit -gt 1073741824 -or
                        ![uint64]::TryParse($Matches[4], [ref]$observed)) {
                        $result.ResourceRequirementsComplete = $false; return
                    }
                    $resourceRequirements.Add([ordered]@{
                        RecordId = $_.RecordId; TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                        Session = $Matches[1]
                        WorkspaceProvider = if ($Matches[2] -ceq 'winfsp-loopback') { 'winfsp' } else { $Matches[2] }
                        StreamLimitBytes = $limit; ObservedFileBytes = $observed
                        Status = if ($observed -gt 1073741824) { 'ExceedsImplementationLimit' }
                            elseif ($observed -gt $limit) { 'TransferLimitReviewRequired' } else { 'ObservedFilesWithinLimit' }
                    })
                } elseif ($_.Id -eq 4205 -and $_.Properties[1].Value -ceq 'resource-provenance') {
                    # Diagnostic fingerprints describe committed bytes, never permission or app identity.
                    $fields = $_.Properties[2].Value -csplit ' '
                    $names = @('session', 'workspace_provider', 'folder_edit', 'read_versions', 'changed_versions',
                        'created_versions', 'reads_dropped', 'changes_dropped', 'creations_dropped')
                    if ($fields.Count -ne $names.Count -or $resourceProvenance.Count -ge 128) {
                        $result.ResourceProvenanceComplete = $false; return
                    }
                    $row = [ordered]@{ RecordId = $_.RecordId; TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o') }
                    for ($i = 0; $i -lt $names.Count; $i++) {
                        $pair = $fields[$i].Split('=', 2)
                        $name = $names[$i]
                        if ($pair.Count -ne 2 -or $pair[0] -cne $name) {
                            $result.ResourceProvenanceComplete = $false; return
                        }
                        $value = $pair[1]
                        $valid = switch -CaseSensitive ($name) {
                            'session' { $value -cmatch '\A(?!0{32}\z)[0-9a-f]{32}\z' }
                            'workspace_provider' { $value -cin @('winfsp-local', 'winfsp-loopback', 'dokany') }
                            'folder_edit' { $value -cin @('0', '1') }
                            { $_ -clike '*_versions' } {
                                if ($value -cnotmatch '\A(?:[0-9a-f]{64}(?:,[0-9a-f]{64}){0,63})?\z') { $false }
                                else {
                                    $versions = @(); if ($value) { $versions = @($value -csplit ',') }
                                    $unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                                    $ok = $true
                                    foreach ($version in $versions) {
                                        if ($version -ceq ('0' * 64) -or !$unique.Add($version)) { $ok = $false }
                                    }
                                    $value = $versions
                                    $ok
                                }
                            }
                            default {
                                $number = [uint32]0
                                $value -cmatch '\A[0-9]{1,10}\z' -and [uint32]::TryParse($value, [ref]$number)
                            }
                        }
                        if (!$valid) { $result.ResourceProvenanceComplete = $false; return }
                        $row[$name] = $value
                    }
                    $row.WorkspaceProvider = if ($row.workspace_provider -ceq 'winfsp-loopback') { 'winfsp' } else { $row.workspace_provider }
                    $resourceProvenance.Add($row)
                } elseif ($_.Id -eq 4205 -and $_.Properties[1].Value -cin @('winfsp-delivery', 'dokany-delivery')) {
                    $fields = $_.Properties[2].Value -csplit ' ', 10
                    $names = @('lookups', 'opens', 'app_lookups', 'app_opens', 'file_opens', 'app_missing_token',
                        'lookup_failure', 'open_failure', 'data_reads')
                    if ($fields.Count -lt $names.Count) { return }
                    $row = [ordered]@{
                        RecordId = $_.RecordId
                        TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                        Provider = $_.Properties[1].Value.Replace('-delivery', '')
                    }
                    for ($i = 0; $i -lt $names.Count; $i++) {
                        $pair = $fields[$i].Split('=', 2)
                        $name = $names[$i]
                        if ($pair.Count -ne 2 -or $pair[0] -cne $name) { return }
                        if ($name -clike '*_failure') {
                            if ($pair[1] -cnotmatch '\A0x[0-9a-f]{8}\z') { return }
                            $row[$name] = $pair[1]
                        } else {
                            $value = [uint32]0
                            if ($pair[1] -cnotmatch '\A[0-9]{1,10}\z' -or -not [uint32]::TryParse($pair[1], [ref]$value)) { return }
                            # Historical records combine regular file and subdirectory handles.
                            $key = if ($name -ceq 'file_opens') { 'non_root_handle_opens' } else { $name }
                            $row[$key] = $value
                        }
                    }
                    if ($fields.Count -gt $names.Count -and $fields[$names.Count] -cmatch
                        ('\Aregular_file_opens=([0-9]{1,10}) subdirectory_opens=([0-9]{1,10})(?: invalid_open_reason=([a-z-]{1,40}))?' +
                         '(?: read_requests=([0-9]{1,10}) read_failures=([0-9]{1,10}) first_read_failure=(0x[0-9a-f]{8})' +
                         '(?: session=((?!0{32} )[0-9a-f]{32}) workspace_provider=(winfsp-local|winfsp-loopback|dokany)' +
                         '(?: first_failed_open_intent=([a-z-]{1,24}))?)?)?(?: |\z)')) {
                        $fileHandles = [uint32]0
                        $directoryHandles = [uint32]0
                        if ([uint32]::TryParse($Matches[1], [ref]$fileHandles) -and
                            [uint32]::TryParse($Matches[2], [ref]$directoryHandles) -and
                            [Math]::Min([uint64][uint32]::MaxValue, [uint64]$fileHandles + $directoryHandles) -eq
                                $row.non_root_handle_opens) {
                            $row.regular_file_opens = $fileHandles
                            $row.subdirectory_opens = $directoryHandles
                            if ($Matches[3] -cin @('invalid-path', 'named-stream-path', 'entry-type-mismatch',
                                'delete-on-close-without-delete', 'overwrite-without-write-data')) {
                                $row.invalid_open_reason = $Matches[3]
                            }
                            $requests = [uint32]0
                            $failed = [uint32]0
                            if ($Matches.ContainsKey(4) -and
                                [uint32]::TryParse($Matches[4], [ref]$requests) -and
                                [uint32]::TryParse($Matches[5], [ref]$failed) -and
                                [Math]::Min([uint64][uint32]::MaxValue, [uint64]$failed + $row.data_reads) -le $requests -and
                                ($failed -eq 0) -eq ($Matches[6] -ceq '0x00000000') -and
                                $Matches[6] -cne '0xc0000011') {
                                $row.read_requests = $requests
                                $row.read_failures = $failed
                                $row.first_read_failure = $Matches[6]
                                $workspaceProvider = $Matches[8]
                                if (($row.Provider -ceq 'dokany' -and $workspaceProvider -ceq 'dokany') -or
                                    ($row.Provider -ceq 'winfsp' -and $workspaceProvider -cin @('winfsp-local', 'winfsp-loopback'))) {
                                    $row.Session = $Matches[7]
                                    $row.WorkspaceProvider = if ($workspaceProvider -ceq 'winfsp-loopback') { 'winfsp' } else { $workspaceProvider }
                                    if ($row.open_failure -cne '0x00000000' -and
                                        $Matches[9] -cin @('directory', 'regular-file', 'unspecified', 'conflicting')) {
                                        $row.first_failed_open_intent = $Matches[9]
                                    }
                                    if ($fields[$names.Count] -cmatch
                                        ('(?:\A| )first_read_failure_pid=([0-9]{1,10}) root_read_failures=([0-9]{1,10})' +
                                         ' non_root_read_failures=([0-9]{1,10})(?: |\z)')) {
                                        $readPid = [uint32]0
                                        $rootFailures = [uint32]0
                                        $otherFailures = [uint32]0
                                        if ([uint32]::TryParse($Matches[1], [ref]$readPid) -and
                                            [uint32]::TryParse($Matches[2], [ref]$rootFailures) -and
                                            [uint32]::TryParse($Matches[3], [ref]$otherFailures) -and
                                            [Math]::Min([uint64][uint32]::MaxValue, [uint64]$rootFailures + $otherFailures) -eq $failed -and
                                            ($failed -ne 0 -or $readPid -eq 0)) {
                                            # Callback PIDs are diagnostics, not helper enrollment or image identity.
                                            $row.first_read_failure_pid = $readPid
                                            $row.root_read_failures = $rootFailures
                                            $row.non_root_read_failures = $otherFailures
                                        }
                                    }
                                }
                            }
                        }
                    }
                    $deliveryDiagnostics.Add($row)
                } elseif ($_.Id -eq 4207) {
                    $row = ConvertFrom-WorkspaceActivity -Provider $_.Properties[1].Value -Summary $_.Properties[2].Value
                    if ($null -ne $row) {
                        $row.RecordId = $_.RecordId
                        $row.ClosedUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                        $records.Add($row)
                    }
                } elseif ($_.Id -eq 4208) {
                    $helper = $_.Properties[1].Value
                    $reason = $_.Properties[2].Value
                    if ($helper -cmatch '\A(?!0{32}\z)[0-9a-f]{32}\z' -and $helper -ine $Profile -and
                        $reason -cin @('profile-unavailable', 'folder-approval-missing', 'collection-not-approved', 'edit-not-approved', 'image-unverified', 'provider-mismatch')) {
                        $unavailableHelpers.Add([ordered]@{
                            RecordId = $_.RecordId
                            TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                            HelperProfileId = $helper
                            Reason = $reason
                        })
                    }
                } elseif ($_.Id -eq 4209) {
                    $session = $_.Properties[1].Value
                    if ($session -cmatch '\A(?!0{32}\z)[0-9a-f]{32}\z' -and $_.Properties[2].Value -ceq 'confirmed') {
                        $successorTransfers.Add([ordered]@{
                            RecordId = $_.RecordId
                            TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                            Session = $session
                        })
                    }
                } elseif ($_.Id -eq 4210) {
                    $session = $_.Properties[1].Value
                    if ($session -cmatch '\A(?!0{32}\z)[0-9a-f]{32}\z' -and $_.Properties[2].Value -ceq 'document-delivery-timed-out') {
                        $deliveryTimeouts.Add([ordered]@{
                            RecordId = $_.RecordId
                            TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                            Session = $session
                        })
                    }
                } elseif ($_.Id -eq 4212) {
                    $session = $_.Properties[1].Value
                    if ($session -cnotmatch '\A(?!0{32}\z)[0-9a-f]{32}\z' -or
                        $_.Properties[2].Value -cnotmatch '\Apid=([1-9][0-9]{0,9})\z') { return }
                    $helperPid = $Matches[1] -as [uint32]
                    if (!$helperPid) { return }
                    if ($startedHelpers.Count -ge 256) { $result.DroppedStartedHelpers++; return }
                    $startedHelpers.Add([ordered]@{
                        RecordId = $_.RecordId
                        TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                        Session = $session
                        ProcessId = $helperPid
                        WorkspaceActivityRecordId = $null
                    })
                } elseif ($_.Id -eq 4213) {
                    if ($_.Properties[1].Value -cne 'job-enrollment' -or $_.Properties[2].Value -cnotmatch
                        '\Aroot_pid=([1-9][0-9]{0,9}) root_created=([1-9][0-9]{0,18}) pid=([1-9][0-9]{0,9}) created=([1-9][0-9]{0,18})\z') { return }
                    $rootProcess = $Matches[1] -as [uint32]
                    $rootCreated = $Matches[2] -as [long]
                    $member = $Matches[3] -as [uint32]
                    $memberCreated = $Matches[4] -as [long]
                    if (!$rootProcess -or !$rootCreated -or !$member -or !$memberCreated -or $rootProcess -eq $member) { return }
                    if ($enrolledProcesses.Count -ge 256) { $result.DroppedEnrolledProcesses++; return }
                    $enrolledProcesses.Add([ordered]@{
                        RecordId = $_.RecordId; TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                        RootProcessId = $rootProcess; RootCreated = [string]$rootCreated
                        ProcessId = $member; ProcessCreated = [string]$memberCreated
                    })
                }
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $result.Status = $_.Exception.Message
            $result.ResourceProvenanceComplete = $false
            $result.ResourceRequirementsComplete = $false
        }
    }
    $result.Sessions = $records.ToArray()
    $result.LaunchFailures = $failures.ToArray()
    $result.ProfileAvailabilityFailures = $profileAvailabilityFailures.ToArray()
    $result.UnavailableHelpers = $unavailableHelpers.ToArray()
    $result.ConfirmedSuccessorTransfers = $successorTransfers.ToArray()
    $result.DeliveryTimeouts = $deliveryTimeouts.ToArray()
    $result.DeliveryDiagnostics = $deliveryDiagnostics.ToArray()
    $result.ResourceProvenance = $resourceProvenance.ToArray()
    $result.ResourceRequirements = $resourceRequirements.ToArray()
    $result.StartedHelpers = $startedHelpers.ToArray()
    $result.EnrolledProcesses = $enrolledProcesses.ToArray()
    if ($result.Status -cne 'No matching closed workspace') { return $result }
    $closuresBySession = @{}
    foreach ($row in $records) {
        $session = $row.session
        if ($closuresBySession.ContainsKey($session)) { $closuresBySession[$session] = $null }
        else { $closuresBySession[$session] = $row }
    }
    $provenanceBySession = @{}
    foreach ($provenance in $resourceProvenance) {
        $session = $provenance.session
        if ($provenanceBySession.ContainsKey($session)) { $provenanceBySession[$session] = $null }
        else { $provenanceBySession[$session] = $provenance }
    }
    if ($result.ResourceProvenanceComplete) {
        foreach ($session in $provenanceBySession.Keys) {
            $provenance = $provenanceBySession[$session]
            $closure = $closuresBySession[$session]
            if ($provenance -and $closure -and $closure.WorkspaceProvider -ceq $provenance.WorkspaceProvider -and
                $provenance.RecordId -gt $closure.RecordId -and $provenance.TimeUtc -cge $closure.ClosedUtc) {
                $closure.ResourceProvenanceRecordId = $provenance.RecordId
            }
        }
    }
    $requirementsBySession = @{}
    foreach ($requirement in $resourceRequirements) {
        $session = $requirement.Session
        if ($requirementsBySession.ContainsKey($session)) { $requirementsBySession[$session] = $null }
        else { $requirementsBySession[$session] = $requirement }
    }
    if ($result.ResourceRequirementsComplete) {
        foreach ($session in $requirementsBySession.Keys) {
            $requirement = $requirementsBySession[$session]; $closure = $closuresBySession[$session]
            if ($requirement -and $closure -and $closure.WorkspaceProvider -ceq $requirement.WorkspaceProvider -and
                $requirement.RecordId -gt $closure.RecordId -and $requirement.TimeUtc -cge $closure.ClosedUtc) {
                $closure.ResourceRequirementsRecordId = $requirement.RecordId
                $requirement.WorkspaceActivityRecordId = $closure.RecordId
                if ($closure.app_sha256 -and $closure.app_sha256 -ieq $ExecutableSha256 -and
                    $requirement.Status -ceq 'TransferLimitReviewRequired') {
                    $requirement.SuggestedMinimumTransferLimitRow = "document-profile-transfer-limit`t@profile@`t$($requirement.ObservedFileBytes)"
                }
            }
        }
    }
    foreach ($failure in $failures) {
        $session = $failure['Session']
        if ($session -and $closuresBySession[$session]) {
            $failure.WorkspaceActivityRecordId = $closuresBySession[$session].RecordId
        }
    }
    foreach ($helper in $startedHelpers) {
        $closure = $closuresBySession[$helper.Session]
        if ($closure -and $helper.RecordId -lt $closure.RecordId -and $helper.TimeUtc -cle $closure.ClosedUtc -and
            $helper.ProcessId -ne $closure.root_pid) {
            $helper.WorkspaceActivityRecordId = $closure.RecordId
        }
    }
    $diagnosticIdsBySession = @{}
    foreach ($diagnostic in $deliveryDiagnostics) {
        $session = $diagnostic['Session']
        if (!$session) { continue }
        $closure = $closuresBySession[$session]
        if (!$closure -or $closure.WorkspaceProvider -cne $diagnostic.WorkspaceProvider) { continue }
        if ($diagnosticIdsBySession.ContainsKey($session)) { $diagnosticIdsBySession[$session] = $null }
        else { $diagnosticIdsBySession[$session] = $diagnostic.RecordId }
    }
    foreach ($session in $diagnosticIdsBySession.Keys) {
        $diagnosticId = $diagnosticIdsBySession[$session]
        if ($null -ne $diagnosticId) { $closuresBySession[$session].DeliveryDiagnosticRecordId = $diagnosticId }
    }
    $timedOutSessions = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($timeout in $deliveryTimeouts) {
        $null = $timedOutSessions.Add($timeout.Session)
        $row = $closuresBySession[$timeout.Session]
        if ($row) {
            $timeout.WorkspaceActivity = [ordered]@{
                Provider = $row.Provider; WorkspaceProvider = $row.WorkspaceProvider
                Opened = $row.opened; DataReads = $row.data_reads; Delivery = $row.delivery; OpenDenials = $row.open_denials
            }
            if ($row.Contains('DeliveryDiagnosticRecordId')) {
                $timeout.WorkspaceActivity.DeliveryDiagnosticRecordId = $row.DeliveryDiagnosticRecordId
            }
        }
    }
    if ($startedHelpers.Count -gt 0) {
        $result.Status = 'Observed started workspace helpers'
    }
    if ($enrolledProcesses.Count -gt 0) {
        $result.Status = 'Observed workspace process enrollments'
    }
    if ($successorTransfers.Count -gt 0) {
        $result.Status = 'Observed confirmed workspace successor transfers'
    }
    if ($unavailableHelpers.Count -gt 0) {
        $result.Status = 'Observed unavailable workspace helpers'
    }
    if ($failures.Count -gt 0 -or $deliveryTimeouts.Count -gt 0) {
        $result.Status = 'Observed workspace launch failures'
    }
    if ($records.Count -gt 0) {
        $result.Status = 'Observed closed workspaces'
        $extensions = @{}
        foreach ($suffix in $FileExtension) {
            $fingerprint = Get-WorkflowExtensionFingerprint -Extension $suffix -Build $ExecutableSha256
            if ($fingerprint) { $extensions[$fingerprint] = $suffix.ToLowerInvariant() }
        }
        $result.Review = @(foreach ($row in $records) {
            $pattern = if ($row.renames -or $row.delete_marks) { 'Rename or delete-mark activity' }
                elseif ($row.writes -or $row.resizes) { 'Write or resize activity' }
                else { 'No write activity observed' }
            [ordered]@{ Session = $row.session; Provider = $row.Provider; WorkspaceProvider = $row.WorkspaceProvider;
                LaunchContext = $row.launch_context; LaunchForm = $row.launch_form; AppSha256 = $row.app_sha256;
                DataReads = $row.data_reads; Delivery = $row.delivery; SavePattern = $pattern;
                SavedRevisionConfirmed = $row.durable_save;
                UnsupportedRequests = $row.unsupported;
                ReviewAdditionalProcesses = $row.helpers.Count -gt 0; ReviewDeniedWrites = $row.write_denials -gt 0 }
        })
        $setupKey = {
            @($_.WorkspaceProvider, $_.launch_context, $_.launch_form, $_.app_sha256, $_.extension_sha256, $_.profile_revision) -join '/'
        }
        $timedOutSetups = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $records | Where-Object { $timedOutSessions.Contains($_.session) } | ForEach-Object -Process $setupKey |
            ForEach-Object { $null = $timedOutSetups.Add($_) }
        $result.ProviderCandidates = @($records | Where-Object {
            $_.WorkspaceProvider -and $_.delivery -ceq 'confirmed' -and
                $_.launch_context -and $_.launch_context -cne 'fixture' -and
                !$timedOutSessions.Contains($_.session)
        } | Group-Object -Property $setupKey | ForEach-Object {
            $provider = $_.Group[0].WorkspaceProvider
            $context = $_.Group[0].launch_context
            $form = $_.Group[0].launch_form
            $build = $_.Group[0].app_sha256
            $fingerprint = $_.Group[0].extension_sha256
            $extension = if ($fingerprint) { $extensions[$fingerprint] }
            $isolation = if ($context -clike 'strict-*') { 'strict' } elseif ($context -clike 'contained-*') { 'contained' }
            $savedSessions = @($_.Group | Where-Object { $_.durable_save -eq $true } |
                ForEach-Object { $_.session } | Sort-Object -Unique)
            $openSessionsByRevision = @{}
            foreach ($row in $_.Group) {
                if (!$row.opened_revision) { continue }
                if (!$openSessionsByRevision.ContainsKey($row.opened_revision)) {
                    $openSessionsByRevision[$row.opened_revision] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                }
                $null = $openSessionsByRevision[$row.opened_revision].Add($row.session)
            }
            $primaryReopenedSaves = @($_.Group | Where-Object {
                if (!$_.durable_save -or !$_.opened_revision -or !$_.saved_revision -or
                    $_.saved_revision -ceq $_.opened_revision) { return $false }
                $opens = $openSessionsByRevision[$_.saved_revision]
                $opens -and ($opens.Count -gt 1 -or !$opens.Contains($_.session))
            } | ForEach-Object { $_.session } | Sort-Object -Unique)
            $resourceReaders = @{}
            foreach ($reader in $_.Group) {
                if (!$reader.Contains('ResourceProvenanceRecordId')) { continue }
                foreach ($revision in $provenanceBySession[$reader.session].read_versions) {
                    if (!$resourceReaders.ContainsKey($revision)) { $resourceReaders[$revision] = [Collections.Generic.List[object]]::new() }
                    $resourceReaders[$revision].Add($reader)
                }
            }
            $resourceReopens = @(foreach ($writer in $_.Group) {
                if (!$writer.durable_save -or !$writer.Contains('ResourceProvenanceRecordId')) { continue }
                $saved = $provenanceBySession[$writer.session]
                if (!$saved -or $saved.folder_edit -cne '1') { continue }
                foreach ($revision in $saved.changed_versions) {
                    if (!$resourceReaders.ContainsKey($revision)) { continue }
                    $reader = @($resourceReaders[$revision] | Where-Object { $_.session -cne $writer.session } | Select-Object -First 1)
                    if (!$reader.Count) { continue }
                    $reader = $reader[0]
                    $read = $provenanceBySession[$reader.session]
                    [ordered]@{
                        SavedSession = $writer.session; ReadSession = $reader.session; ResourceVersion = $revision
                        SaveActivityRecordId = $writer.RecordId; ReadActivityRecordId = $reader.RecordId
                        SaveProvenanceRecordId = $saved.RecordId; ReadProvenanceRecordId = $read.RecordId
                    }
                    break
                }
            })
            $reopenedSaves = @(@($primaryReopenedSaves) + @($resourceReopens | ForEach-Object { $_.SavedSession }) | Sort-Object -Unique)
            $requirements = @($_.Group | Where-Object { $_.Contains('ResourceRequirementsRecordId') } |
                ForEach-Object { $requirementsBySession[$_.session] })
            $minimumLimit = [uint64]0
            foreach ($requirement in $requirements) { $minimumLimit = [Math]::Max($minimumLimit, $requirement.ObservedFileBytes) }
            $transferLimitRow = if ($build -and $build -ieq $ExecutableSha256 -and $minimumLimit -le 1073741824 -and
                @($requirements | Where-Object Status -ceq 'TransferLimitReviewRequired').Count) {
                "document-profile-transfer-limit`t@profile@`t$minimumLimit"
            }
            $profileOptions = @()
            if ($context -ceq 'strict-signed-in') {
                $profileOptions = @{ WorkspaceProvider = $provider }
            } elseif ($context -cin @('contained-signed-in', 'contained-signed-in-desktop') -and
                $provider -cin @('winfsp-local', 'dokany')) {
                $profileOptions = @{ WorkspaceProvider = $provider; SignedInContained = $true }
            } elseif ($provider -cne 'winfsp' -and $context -cin @('strict-companion-desktop', 'contained-companion-desktop')) {
                $profileOptions = @{ WorkspaceProvider = $provider; CompanionWorkspace = $true; CompanionIsolation = $isolation }
            }
            if ($form -ceq 'custom') {
                $profileOptions = @()
            } elseif ($form -cin @('workspace-file', 'workspace-omit')) {
                if ($provider -ceq 'dokany' -and $context -cin @('strict-companion-desktop', 'contained-companion-desktop')) {
                    $profileOptions += @{ WorkspaceWorkingDirectory = $true; OmitWorkspaceFileArgument = ($form -ceq 'workspace-omit') }
                } else { $profileOptions = @() }
            }
            $prepareProfiles = @()
            if ($profileOptions.Count -gt 0 -and $form -and $extension -and $build -ieq $ExecutableSha256 -and
                !$timedOutSetups.Contains($_.Name)) {
                $prepareProfiles += $profileOptions + @{ Access = 'view' }
                if ($reopenedSaves.Count -gt 0) { $prepareProfiles += $profileOptions + @{ Access = 'view-edit' } }
            }
            $suggestedRow = if ($prepareProfiles.Count) { "document-profile-workspace-provider`t@profile@`t$provider" }
            [ordered]@{
                WorkspaceProvider = $provider
                LaunchContext = $context
                LaunchForm = $form
                ProfileRevision = $_.Group[0].profile_revision
                AppSha256 = $build
                FileExtension = $extension
                ExtensionFingerprint = $fingerprint
                SessionsWithConfirmedDelivery = @($_.Group | ForEach-Object { $_.session } | Sort-Object -Unique).Count
                SessionsWithReads = @($_.Group | Where-Object { $_.data_reads -gt 0 } |
                    ForEach-Object { $_.session } | Sort-Object -Unique).Count
                SessionsWithConfirmedSave = $savedSessions.Count
                SessionsWithVerifiedReopen = $reopenedSaves.Count
                ResourceReopenEvidence = $resourceReopens
                ResourceRequirementsRecordIds = @($requirements | ForEach-Object { $_.RecordId })
                MinimumObservedTransferLimitBytes = $minimumLimit
                SuggestedMinimumTransferLimitRow = $transferLimitRow
                SessionsWithUnsupportedRequests = @($_.Group | Where-Object { $_.unsupported } |
                    ForEach-Object { $_.session } | Sort-Object -Unique).Count
                PrepareProfiles = $prepareProfiles
                SuggestedRow = $suggestedRow
                SuggestedIsolationRow = if ($suggestedRow -and $isolation) { "document-profile-isolation`t@profile@`t$isolation" }
            }
        })
    }
    return $result
}

function Get-WorkspaceQualification {
    param($Activity, [string] $Build, [string[]] $FileExtensions, [string] $Access,
        [string] $Provider, [string] $Context, [string] $Form, [string] $ProfileRevision, $TraceActivity)

    $closureCounts = @{}
    foreach ($closure in $Activity.Sessions) { $closureCounts[$closure.session]++ }
    $diagnosticsById = @{}
    foreach ($diagnostic in $Activity.DeliveryDiagnostics) { $diagnosticsById[$diagnostic.RecordId] = $diagnostic }
    $traceByClosure = @{}
    if ($TraceActivity) {
        foreach ($traceSession in $TraceActivity.SelectedTraceDocumentSessions) {
            $traceByClosure[[long]$traceSession.WorkspaceActivityRecordId] = $traceSession
        }
    }
    $failureIdsByClosure = @{}
    foreach ($failure in $Activity.LaunchFailures) {
        $closureId = $failure['WorkspaceActivityRecordId']
        if ($null -eq $closureId) { continue }
        if (!$failureIdsByClosure.ContainsKey($closureId)) { $failureIdsByClosure[$closureId] = [Collections.Generic.List[long]]::new() }
        $failureIdsByClosure[$closureId].Add($failure.RecordId)
    }
    $suffixes = @($FileExtensions | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
    $workflows = @(foreach ($extension in $suffixes) {
        $fingerprint = Get-WorkflowExtensionFingerprint -Extension $extension -Build $Build
        if (!$fingerprint) { throw "The qualification file type is invalid: $extension" }
        $closures = @($Activity.Sessions | Where-Object {
            $_.app_sha256 -ieq $Build -and $_.extension_sha256 -ceq $fingerprint -and
                $_.WorkspaceProvider -ceq $Provider -and $_.launch_context -ceq $Context -and $_.launch_form -ceq $Form -and
                ($Form -cne 'custom' -or ($ProfileRevision -and $_.profile_revision -ceq $ProfileRevision))
        })
        $sessions = @($closures | ForEach-Object { $_.session })
        $timeouts = @($Activity.DeliveryTimeouts | Where-Object { $sessions -ccontains $_.Session } |
            ForEach-Object { [ordered]@{ RecordId = $_.RecordId; TimeUtc = $_.TimeUtc; Session = $_.Session } })
        $matching = @($Activity.ProviderCandidates | Where-Object {
            $_.AppSha256 -ieq $Build -and $_.FileExtension -ceq $extension -and
                $_.ExtensionFingerprint -ceq $fingerprint -and $_.WorkspaceProvider -ceq $Provider -and
                $_.LaunchContext -ceq $Context -and $_.LaunchForm -ceq $Form -and
                ($Form -cne 'custom' -or ($ProfileRevision -and $_.ProfileRevision -ceq $ProfileRevision))
        })
        $matchingAccess = if ($Form -ceq 'custom') {
            if ($matching.Count) { 'view' }
            if ($matching | Where-Object SessionsWithVerifiedReopen -gt 0) { 'view-edit' }
        } else {
            @($matching | ForEach-Object { $_.PrepareProfiles } | ForEach-Object { $_.Access })
        }
        $result = if ($timeouts.Count) { 'DeliveryTimedOut' }
            elseif ($matchingAccess -ccontains $Access) { 'Qualified' }
            elseif (!$matching.Count) { 'DeliveryUnverified' }
            elseif ($matchingAccess -cnotcontains 'view') { 'SetupUnavailable' }
            elseif ($Access -ceq 'view-edit' -and !($matching | Where-Object SessionsWithConfirmedSave -gt 0)) { 'SaveUnverified' }
            else { 'ReopenUnverified' }
        $firstUnmet = switch ($result) {
            { $_ -cin @('DeliveryTimedOut', 'DeliveryUnverified') } { 'SelectedDocumentDelivery' }
            'SetupUnavailable' { 'ProfileSetup' }
            'SaveUnverified' { 'DurableSave' }
            'ReopenUnverified' { 'IndependentReopen' }
        }
        $evidence = @(foreach ($closure in $closures) {
            if ($closureCounts[$closure.session] -ne 1) { continue }
            $diagnosticId = $closure['DeliveryDiagnosticRecordId']
            $diagnostic = if ($null -ne $diagnosticId) { $diagnosticsById[$diagnosticId] }
            $lastVerified = if ($closure.delivery -ceq 'confirmed' -and $closure.durable_save -eq $true) { 'DurableSave' }
                elseif ($closure.delivery -ceq 'confirmed') { 'SelectedDocumentDelivery' }
                elseif ($closure.data_reads -gt 0) { 'WorkspaceDataRead' }
                elseif ($diagnostic -and $diagnostic['read_requests'] -gt 0) { 'WorkspaceReadRequested' }
                elseif ($diagnostic -and $diagnostic['regular_file_opens'] -gt 0) { 'WorkspaceRegularFileOpened' }
                elseif ($closure.opened -gt 0) { 'WorkspaceHandleOpened' }
                else { 'WorkspaceClosed' }
            $sessionEvidence = [ordered]@{
                Session = $closure.session
                WorkspaceActivityRecordId = $closure.RecordId
                LastVerifiedStep = $lastVerified
                DeliveryDiagnosticRecordId = $diagnosticId
                ResourceProvenanceRecordId = $closure['ResourceProvenanceRecordId']
                ResourceRequirementsRecordId = $closure['ResourceRequirementsRecordId']
                LaunchFailureRecordIds = @(if ($failureIdsByClosure.ContainsKey($closure.RecordId)) { $failureIdsByClosure[$closure.RecordId].ToArray() })
            }
            if ($diagnostic -and $diagnostic['open_failure'] -and $diagnostic['open_failure'] -cne '0x00000000') {
                $sessionEvidence.FirstOpenFailure = [ordered]@{
                    Status = $diagnostic['open_failure']
                    RequestedEntry = $diagnostic['first_failed_open_intent']
                }
                if ($diagnostic['invalid_open_reason']) {
                    $sessionEvidence.FirstOpenFailure.Reason = $diagnostic['invalid_open_reason']
                }
            }
            if ($diagnostic -and $diagnostic['read_failures'] -gt 0) {
                $sessionEvidence.FirstWorkspaceReadFailure = [ordered]@{
                    Status = $diagnostic['first_read_failure']
                    RequestProcessId = if ($diagnostic['first_read_failure_pid']) { $diagnostic['first_read_failure_pid'] } else { $null }
                }
                if ($diagnostic.Contains('root_read_failures')) {
                    $sessionEvidence.FirstWorkspaceReadFailure.RootProcessFailures = $diagnostic['root_read_failures']
                    $sessionEvidence.FirstWorkspaceReadFailure.OtherProcessFailures = $diagnostic['non_root_read_failures']
                }
            }
            $trace = $traceByClosure[[long]$closure.RecordId]
            if ($trace -and $trace.Session -ceq $closure.session) {
                $sessionEvidence.SelectedTraceDocumentOperations = $trace.Operations
                if ($trace['FirstFailure']) {
                    $sessionEvidence.FirstSelectedTraceDocumentFailure = $trace['FirstFailure']
                }
                if ($trace['Completions']) {
                    $sessionEvidence.SelectedTraceDocumentCompletions = $trace['Completions']
                }
                if ($trace['Control']) { $sessionEvidence.ControlTraceDocument = $trace['Control'] }
            }
            $sessionEvidence
        })
        [ordered]@{
            FileExtension = $extension
            Result = $result
            FirstUnmetRequirement = $firstUnmet
            SessionEvidence = $evidence
            DeliveryTimeouts = $timeouts
        }
    })
    [ordered]@{
        Passed = $workflows.Count -gt 0 -and @($workflows | Where-Object Result -cne 'Qualified').Count -eq 0
        Access = $Access
        WorkspaceProvider = $Provider
        LaunchContext = $Context
        LaunchForm = $Form
        ProfileRevision = $ProfileRevision
        Workflows = $workflows
    }
}

function Get-KernelEventFields {
    param($Event)

    [xml]$xml = $Event.ToXml()
    $fields = @{}
    foreach ($node in $xml.SelectNodes('//*[local-name()="EventData"]/*[local-name()="Data"]')) {
        $fields[$node.GetAttribute('Name')] = $node.InnerText
    }
    return $fields
}

function Get-AppTraceComponentIndex {
    param([string] $Directory, [object[]] $Components)

    $index = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    if (-not $Directory -or -not $Components) { return ,$index }
    if (-not ('Mexasafe.AppTracePath' -as [type])) {
        Add-Type -Namespace Mexasafe -Name AppTracePath -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern uint QueryDosDevice(string name, System.Text.StringBuilder path, uint length);
'@
    }
    $device = [Text.StringBuilder]::new(1024)
    $drive = [IO.Path]::GetPathRoot($Directory).TrimEnd('\')
    $hasDevice = [Mexasafe.AppTracePath]::QueryDosDevice($drive, $device, $device.Capacity) -ne 0
    foreach ($component in $Components) {
        if ($component.Kind -notin @('Executable', 'Module')) { continue }
        $path = Join-Path $Directory $component.RelativePath
        $index[$path] = $component
        $index[('\??\' + $path)] = $component
        $index[('\\?\' + $path)] = $component
        if ($hasDevice) { $index[($device.ToString().Split([char]0)[0] + $path.Substring(2))] = $component }
    }
    return ,$index
}

function Get-ExternalTraceExecutableIndex {
    param([string[]] $Paths, [string] $ApplicationDirectory)

    $index = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    $appPrefix = $ApplicationDirectory.TrimEnd('\') + '\'
    foreach ($path in $Paths | Sort-Object -Unique) {
        $file = Get-Item -LiteralPath $path -Force
        if ($file -isnot [IO.FileInfo] -or $file.Extension -ine '.exe' -or
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file.FullName.StartsWith($appPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Select a separately installed executable for external trace identification.'
        }
        Assert-ProtectedReleaseDirectory $file.Directory
        if ((Get-AppComponentKind $file -RequirePeHeader) -cne 'Executable') {
            throw 'The external trace component must be a Windows executable.'
        }
        $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
            if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate) {
                throw 'External trace identification requires a valid Authenticode signature.'
            }
            $identity = [ordered]@{
                FileName = $file.Name
                InstalledSha256 = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()
                InstalledPublisherSha256 = (Get-ReleaseCertificateSha256 $signature.SignerCertificate).ToLowerInvariant()
            }
        } finally { $stream.Dispose() }
        $aliases = Get-AppTraceComponentIndex -Directory $file.DirectoryName -Components @(@{ Kind = 'Executable'; RelativePath = $file.Name })
        foreach ($alias in $aliases.Keys) { $index[$alias] = $identity }
    }
    return ,$index
}

function Get-AppComponentReview {
    param([string] $Directory, [object[]] $Observed, [bool] $ProtectedInstallation)

    foreach ($component in $Observed | Sort-Object Role, RelativePath | Select-Object -First 128) {
        $entry = [ordered]@{ RelativePath = $component.RelativePath; Role = $component.Role;
            Sha256 = $null; Signature = $null; PublisherSha256 = $null; SuggestedRow = $null; Review = $null }
        try {
            $file = Get-Item -LiteralPath (Join-Path $Directory $component.RelativePath) -Force
            if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'The observed installation component is no longer a regular file.'
            }
            if ($ProtectedInstallation) { Assert-ProtectedReleaseDirectory $file.Directory }
            $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
            try {
                $entry.Sha256 = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()
                $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
                $entry.Signature = [string]$signature.Status
                if ($signature.Status -eq 'Valid' -and $signature.SignerCertificate) {
                    $entry.PublisherSha256 = (Get-ReleaseCertificateSha256 $signature.SignerCertificate).ToLowerInvariant()
                }
                $pin = $entry.PublisherSha256
                if ($ProtectedInstallation -and $entry.Signature -ceq 'NotSigned' -and
                    $component.Role -ceq 'loaded-module' -and $Directory -ine $file.Directory.Root.FullName -and
                    (Get-AppComponentKind -File $file -RequirePeHeader) -ceq 'Module') {
                    $pin = 'hash-only'
                    $entry.Review = 'Requires a collection-only companion profile.'
                }
            } finally { $stream.Dispose() }
            if ($ProtectedInstallation -and $pin -and
                ($component.Role -cne 'workspace-helper' -or $file.Extension -ieq '.exe')) {
                $entry.SuggestedRow = "document-profile-dependency`t@profile@`t$($file.FullName)`t$($entry.Sha256)`t$pin"
                if ($component.Role -ceq 'workspace-helper') { $entry.SuggestedRow += "`tworkspace-helper" }
            }
        } catch { $entry.Review = $_.Exception.Message }
        $entry
    }
}

function Read-ApplicationAnalysisReport {
    param([string] $Path, [string] $ReportDigest, [ValidateSet('ComponentReview', 'WorkspaceActivity')]
        [string] $Section = 'ComponentReview')

    $file = Get-Item -LiteralPath $Path -Force
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The reviewed analysis must be a regular JSON file.'
    }
    $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    try {
        $length = $stream.Length
        if ($length -eq 0 -or $length -gt 4MB) { throw 'The reviewed analysis must be at most 4 MiB.' }
        $reader = [IO.BinaryReader]::new($stream)
        $bytes = $reader.ReadBytes([int]$length)
        $digest = Get-ApplicationPolicySha256 $bytes
        if ($bytes.Length -ne $length -or ($ReportDigest -and $digest -ine $ReportDigest)) {
            throw 'The analysis report does not match its reviewed SHA-256.'
        }
    } finally { $stream.Dispose() }
    $report = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) | ConvertFrom-Json
    if ($null -eq $report -or $null -eq $report.PSObject.Properties[$Section] -or
        $report.Format -ne 1 -or $report.Executable -isnot [string]) {
        $observations = if ($Section -ceq 'WorkspaceActivity') { 'workspace' } else { 'component' }
        throw "Select an application analysis report with $observations observations."
    }
    @{ Path = $file.FullName; Digest = $digest; Report = $report }
}

function Get-AnalyzedApplicationSetups {
    param([pscustomobject] $Report, [string] $Executable, [string] $Digest, [string] $Access)

    if ($Report.Executable -ine $Executable -or $Report.Sha256 -ine $Digest) {
        throw 'The analysis report describes a different executable or version.'
    }
    if ($Report.WorkspaceActivity.ProfileId -cnotmatch '\A(?!0{32}\z)[0-9a-fA-F]{32}\z') {
        throw 'Select a workspace analysis report that identifies the observed profile.'
    }
    $providers = @('', 'winfsp', 'winfsp-local', 'dokany')
    foreach ($candidate in $Report.WorkspaceActivity.ProviderCandidates) {
        $build = $candidate.PSObject.Properties['AppSha256']
        if (!$build -or $build.Value -cnotmatch '\A(?!0{64}\z)[0-9a-f]{64}\z' -or $build.Value -ine $Digest) { continue }
        $extension = $candidate.PSObject.Properties['FileExtension']
        $observed = $candidate.PSObject.Properties['ExtensionFingerprint']
        if (!$extension -or !$observed) { continue }
        $fingerprint = Get-WorkflowExtensionFingerprint -Extension $extension.Value -Build $Digest
        if (!$fingerprint -or $fingerprint -cne $observed.Value) { continue }
        $provider = [array]::IndexOf($providers, $candidate.WorkspaceProvider)
        $deliveryCount = $candidate.PSObject.Properties['SessionsWithConfirmedDelivery']
        $reopenCount = $candidate.PSObject.Properties['SessionsWithVerifiedReopen']
        if ($provider -le 0 -or -not $deliveryCount -or
            ($deliveryCount.Value -isnot [int] -and $deliveryCount.Value -isnot [long]) -or $deliveryCount.Value -lt 1 -or
            ($Access -ceq 'view-edit' -and (-not $reopenCount -or
                ($reopenCount.Value -isnot [int] -and $reopenCount.Value -isnot [long]) -or $reopenCount.Value -lt 1))) { continue }
        $preparedAccess = @($candidate.PrepareProfiles | ForEach-Object { $_.Access })
        if ($preparedAccess -cnotcontains $Access) { continue }
        $launch = switch -CaseSensitive ($candidate.LaunchContext) {
            'strict-signed-in' { 0 }
            'strict-companion-desktop' { if ($provider -gt 1) { 1 } }
            'contained-companion-desktop' { if ($provider -gt 1) { 3 } }
            'contained-signed-in' { if ($provider -gt 1) { 5 } }
            'contained-signed-in-desktop' { if ($provider -gt 1) { 5 } }
        }
        if ($null -eq $launch) { continue }
        $form = $candidate.PSObject.Properties['LaunchForm']
        $omitFile = $false
        if ($form -and $form.Value -cin @('workspace-file', 'workspace-omit')) {
            if ($provider -ne 3 -or $launch -notin 1, 3) { continue }
            $launch++
            $omitFile = $form.Value -ceq 'workspace-omit'
        } elseif (!$form -or $form.Value -cne 'app-directory') { continue }
        [pscustomobject]@{ Provider = $provider; Launch = $launch; OmitFileArgument = $omitFile; FileExtension = $extension.Value }
    }
}

function Get-ReviewedAppComponentRows {
    param([string] $Path, [string] $ReportDigest, [string[]] $Selections,
        [IO.FileInfo] $Application, [string] $ApplicationDigest, [string] $Publisher,
        [string] $Profile, [bool] $UseCompanion, [bool] $UseProtectedFolder)

    $report = (Read-ApplicationAnalysisReport -Path $Path -ReportDigest $ReportDigest).Report
    if ($report.Executable -ine $Application.FullName -or $report.Sha256 -isnot [string] -or $report.Sha256 -ine $ApplicationDigest -or
        $report.PublisherSha256 -isnot [string] -or $report.PublisherSha256 -ine $Publisher) {
        throw 'The reviewed analysis does not describe this installed application and its observed components.'
    }
    $selected = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $root = $Application.DirectoryName.TrimEnd('\') + '\'
    $helpers = 0
    foreach ($relative in $Selections) {
        if (-not $relative -or [IO.Path]::IsPathRooted($relative) -or
            $relative -match '[:/\p{Cc}]|(?:^|\\)\.{1,2}(?:\\|$)') {
            throw 'Select component paths relative to the analyzed application directory.'
        }
        $path = [IO.Path]::GetFullPath((Join-Path $Application.DirectoryName $relative))
        if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or
            $path -ieq $Application.FullName -or -not $selected.Add($path)) {
            throw 'Each selected dependency must be a distinct component of the application installation.'
        }
        $observed = @($report.ComponentReview | Where-Object { $_.RelativePath -is [string] -and $_.RelativePath -ieq $relative })
        if ($observed.Count -ne 1 -or $observed[0].Role -isnot [string] -or
            $observed[0].Role -cnotin @('loaded-module', 'workspace-helper') -or
            $observed[0].Signature -isnot [string] -or $observed[0].Signature -cnotin @('Valid', 'NotSigned')) {
            throw "Select one reviewed component observation for $relative."
        }
        $component = $observed[0]
        if (($component.Signature -ceq 'Valid' -and $component.PublisherSha256 -isnot [string]) -or
            ($component.Signature -ceq 'NotSigned' -and $null -ne $component.PublisherSha256)) {
            throw "The reviewed component has inconsistent signature evidence: $relative."
        }
        if ($component.Signature -ceq 'NotSigned' -and
            ($component.Role -cne 'loaded-module' -or -not $UseCompanion -or -not $UseProtectedFolder)) {
            throw 'An unsigned dependency requires an observed module, -CompanionWorkspace, and -ProtectedFolderScope.'
        }
        if ($component.Role -ceq 'workspace-helper') {
            if (-not $UseCompanion) { throw 'A reviewed workspace helper requires -CompanionWorkspace.' }
            $helpers++
            if ($helpers -gt 16) { throw 'Select at most 16 workspace helpers.' }
        }
        $onDisk = @{ RelativePath = $path.Substring($root.Length); Role = $component.Role }
        $current = Get-AppComponentReview -Directory $Application.DirectoryName -Observed @($onDisk) -ProtectedInstallation $true
        if (-not $current.SuggestedRow -or $component.Sha256 -isnot [string] -or $current.Sha256 -ine $component.Sha256 -or
            $current.Signature -cne $component.Signature -or $current.PublisherSha256 -ine $component.PublisherSha256) {
            throw "The installed component no longer matches the reviewed digest and signature status: $relative."
        }
        $current.SuggestedRow.Replace("`t@profile@`t", "`t$Profile`t")
    }
}

function ConvertTo-WorkspaceTracePath {
    param([string] $Path)

    if (-not $Path) { return }
    if ($Path.StartsWith('\\?\') -or $Path.StartsWith('\??\')) {
        $Path = $Path.Substring(4)
        if ($Path.StartsWith('UNC\', [StringComparison]::OrdinalIgnoreCase)) {
            $Path = '\\' + $Path.Substring(4)
        } elseif ($Path -match '\AVolume\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\\') {
            return @{ Namespace = 'volume-guid'; Path = $Path }
        }
    }
    if ($Path -match '\A[A-Za-z]:\\') { return @{ Namespace = 'dos'; Path = $Path } }
    if ($Path -match '\A\\Device\\[^\\]+\\') { return @{ Namespace = 'device'; Path = $Path } }
    if ($Path -match '\A\\\\[^\\]+\\[^\\]+\\') { return @{ Namespace = 'unc'; Path = $Path } }
}

function Get-ApplicationTraceAnalysis {
    param([string] $Path, [DateTime] $Start, [DateTime] $End, [object[]] $Sessions, [string[]] $Roots,
        [string] $InstallationDirectory, [object[]] $Components, [uint32] $StartupPid, [string] $StartupImage,
        [string[]] $DocumentPaths, [string[]] $ControlRoots, [string[]] $ControlPaths,
        [object[]] $StartedHelpers, [object[]] $EnrolledProcesses, $ExternalExecutableIndex)

    $trace = Get-Item -LiteralPath $Path -Force
    if ($trace -isnot [IO.FileInfo] -or $trace.Extension -ine '.etl' -or ($trace.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Select a stopped ETW capture file.'
    }
    $startUtc = $Start.ToUniversalTime()
    $endUtc = $End.ToUniversalTime()
    $baseline = $StartupPid -and $DocumentPaths
    $requireUniqueDescendantPids = $baseline -or !$StartupPid
    $result = [ordered]@{ Sources = @(); SeenProcesses = 0; ReusedPids = 0; ImageLoads = 0; RegistryEvents = 0; NetworkConnects = 0; ObservedComponents = @();
        ObservedComClassLookups = @(); DroppedComClassLookups = 0;
        ObservedMachineRegistryOpenDenials = @(); DroppedMachineRegistryOpenDenials = 0;
        ObservedChildExecutables = @(); UnattributedChildStarts = 0; ObservedProcessExits = @(); UnmatchedProcessStops = 0;
        ObservedDescendantStarts = @(); DroppedDescendantStarts = 0; UnmatchedParentSequences = 0;
        ObservedChildProcessMitigations = @(); DroppedChildProcessMitigations = 0;
        ObservedDescendantOpenFailures = @(); DroppedDescendantOpenDiagnostics = 0;
        BrokerRecordedHelperStarts = @(); DroppedBrokerRecordedHelperStarts = 0;
        BrokerRecordedProcessEnrollments = @();
        StartupDescendantStarts = 0; DroppedStartupDescendants = 0; StartupProcessRecommendation = $null;
        StartupDescendantExits = @(); DroppedStartupDescendantExits = 0;
        FileWrites = 0; WritesInWorkspace = 0; WritesOutsideWorkspace = 0; UnresolvedWrites = 0; DroppedFileIdentities = 0;
        FileKeyNameWrites = 0; FileKeyOpenWrites = 0; IssuingThreadWrites = 0; DroppedThreads = 0;
        UnresolvedWithoutName = 0; UnresolvedNamespace = 0; DroppedFileKeys = 0;
        PagingWrites = 0; UnresolvedPagingWrites = 0;
        CompletedWorkspaceFileOperations = 0; WorkspaceFileOperations = @(); WorkspaceFileOperationFailures = @(); DroppedFileOperationDiagnostics = 0;
        SelectedTraceDocumentOperations = @(); SelectedTraceDocumentSessions = @(); FirstOrdinaryDocumentFailure = $null;
        OrdinaryDocumentCompletions = $null;
        Status = 'No attributable process start'; Observation = $(if ($baseline) { 'OrdinaryDocument' } elseif ($StartupPid) { 'Startup' } else { 'Workspace' }) }
    $workspacePrefixes = @($Roots | Where-Object { $_ } | ForEach-Object {
        ConvertTo-WorkspaceTracePath ($_.TrimEnd('\') + '\')
    })
    $controlPrefixes = @($ControlRoots | Where-Object { $_ } | ForEach-Object {
        ConvertTo-WorkspaceTracePath ($_.TrimEnd('\') + '\')
    })
    $traceDocuments = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $controlDocuments = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $documentKey = {
        param([string] $DocumentPath, [object[]] $Prefixes)
        $document = ConvertTo-WorkspaceTracePath $documentPath
        foreach ($prefix in $Prefixes) {
            if ($document -and $document.Namespace -ceq $prefix.Namespace -and
                $document.Path.StartsWith($prefix.Path, [StringComparison]::OrdinalIgnoreCase)) {
                $relative = $document.Path.Substring($prefix.Path.Length)
                if ($relative -and $relative -notmatch '(?:\A|\\)\.{1,2}(?:\\|\z)|[:/]|\\\\|\\\z') {
                    return "$($document.Namespace):$($document.Path)"
                }
            }
        }
        throw 'Each workspace trace document must identify a file under a declared trace root.'
    }
    foreach ($documentPath in $DocumentPaths) {
        $null = $traceDocuments.Add((& $documentKey $documentPath $workspacePrefixes))
    }
    foreach ($documentPath in $ControlPaths) {
        $key = & $documentKey $documentPath $controlPrefixes
        if ($traceDocuments.Contains($key)) { throw 'Select different files for the protected document and ordinary control.' }
        $null = $controlDocuments.Add($key)
    }
    $selected = [Collections.Generic.HashSet[uint32]]::new()
    $helpers = [Collections.Generic.HashSet[uint32]]::new()
    $closuresByProcess = @{}
    $closuresBySession = @{}
    $helperAudits = @{}
    $sessionCounts = @{}
    foreach ($session in $Sessions) {
        if ($session['session']) { $sessionCounts[$session['session']]++ }
    }
    foreach ($session in $Sessions) {
        $null = $selected.Add($session.root_pid)
        foreach ($process in $session.helpers) { $null = $selected.Add($process); $null = $helpers.Add($process) }
        $closed = $session['ClosedUtc'] -as [DateTimeOffset]
        $sessionId = $session['session']
        $recordId = $session['RecordId'] -as [long]
        $closure = if ($closed -and $sessionId -and $recordId -gt 0 -and $sessionCounts[$sessionId] -eq 1) {
            @{ Session = $sessionId; RecordId = $recordId; RootProcessId = [uint32]$session.root_pid
                ClosedUtc = $closed.UtcDateTime; Operations = @{}; FirstFailure = $null
                Completions = @{ Observed = [Collections.Generic.List[object]]::new(); Omitted = 0 }
                Control = $(if ($controlDocuments.Count) {
                    @{ Operations = @{}; FirstFailure = $null; Completions = @{ Observed = [Collections.Generic.List[object]]::new(); Omitted = 0 } }
                }) }
        }
        if ($closure) { $closuresBySession[$sessionId] = $closure }
        foreach ($process in @($session.root_pid) + @($session.helpers)) {
            if (!$process) { continue }
            $processKey = [uint32]$process
            if ($closuresByProcess.ContainsKey($processKey)) { $closuresByProcess[$processKey] = $null }
            else { $closuresByProcess[$processKey] = $closure }
        }
    }
    foreach ($audit in $StartedHelpers) {
        $process = $audit['ProcessId'] -as [uint32]
        $sessionId = $audit['Session']
        if (!$process -or !$sessionId -or $selected.Contains($process)) { continue }
        $closure = $closuresBySession[$sessionId]
        $rootClosure = if ($closure) { $closuresByProcess[$closure.RootProcessId] }
        $logged = $audit['TimeUtc'] -as [DateTimeOffset]
        $recordId = $audit['RecordId'] -as [long]
        if (!$rootClosure -or $rootClosure.RecordId -ne $closure.RecordId -or
            $closure.RecordId -ne $audit['WorkspaceActivityRecordId'] -or
            $recordId -le 0 -or $recordId -ge $closure.RecordId -or !$logged -or $logged.UtcDateTime -gt $closure.ClosedUtc -or
            $logged.UtcDateTime -lt $startUtc) {
            continue
        }
        if ($helperAudits.ContainsKey($process)) { $helperAudits[$process] = $null }
        else { $helperAudits[$process] = @{ Closure = $closure; TimeUtc = $logged.UtcDateTime; RecordId = $recordId } }
    }
    foreach ($process in $helperAudits.Keys) {
        $audit = $helperAudits[$process]
        if (!$audit) { continue }
        $null = $selected.Add($process)
        $null = $helpers.Add($process)
        $closuresByProcess[$process] = $audit.Closure
    }
    if ($StartupPid) {
        $null = $selected.Add($StartupPid)
        $Components = @($Components | Where-Object { $_ }) + @(@{ Kind = 'Executable'; RelativePath = $StartupImage })
    }
    if ($selected.Count -eq 0) { return $result }

    $enrollmentClaims = @{}
    $enrollmentRoots = @{}
    foreach ($audit in $EnrolledProcesses) {
        $closure = $closuresByProcess[[uint32]$audit.RootProcessId]
        $time = $audit.TimeUtc -as [DateTimeOffset]
        if (!$closure -or $closure.RootProcessId -ne $audit.RootProcessId -or
            !$time -or $time.UtcDateTime -gt $closure.ClosedUtc -or
            $audit.RecordId -le 0 -or $audit.RecordId -ge $closure.RecordId) { continue }
        $key = "$($audit.ProcessId)/$($audit.ProcessCreated)"
        $rootKey = "$($audit.RootProcessId)/$($audit.RootCreated)"
        if ($enrollmentClaims.ContainsKey($key)) { $enrollmentClaims[$key] = $null }
        else { $enrollmentClaims[$key] = @{ Audit = $audit; At = $time.UtcDateTime;
                RootKey = $rootKey; Closure = $closure } }
        $enrollmentRoots[$rootKey] = $null
    }
    $readCreationFileTime = {
        param([string] $Value)
        $ticks = $Value -as [long]
        if ($ticks -gt 0) { return $ticks }
        if ($Value -match '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T.*(?:Z|[+-][0-9]{2}:[0-9]{2})\z') {
            $date = $Value -as [DateTimeOffset]
            if ($date -and $date.UtcDateTime.Year -ge 1601) { return $date.UtcDateTime.ToFileTimeUtc() }
        }
    }
    $matchedEnrollments = @{}
    $activeEnrollments = @{}
    $seen = [Collections.Generic.HashSet[uint32]]::new()
    $processStartOrdinal = 0L
    $active = [Collections.Generic.HashSet[uint32]]::new()
    $fileActors = [Collections.Generic.HashSet[uint32]]::new()
    $descendantsSeen = [Collections.Generic.HashSet[uint32]]::new()
    $processStarts = @{}
    $processExits = @{}
    $activeDescendants = @{}
    $descendantStarts = [Collections.Generic.List[object]]::new()
    $childProcessMitigations = [Collections.Generic.List[object]]::new()
    $brokerRecordedHelperStarts = [Collections.Generic.List[object]]::new()
    $recordDescendantStart = {
        param([uint32] $Process, [uint32] $Parent, [uint32] $Root, $RelativePath, $Closure,
            [bool] $BrokerRecordedHelper, [long] $StartOrdinal, $ExternalExecutable)
        $row = [ordered]@{
            ProcessId = $Process
            ParentProcessId = $Parent
            RootProcessId = $Root
            ProcessStartOrdinal = $StartOrdinal
            RelativePath = $RelativePath
            BrokerRecordedHelper = $BrokerRecordedHelper
            WorkspaceActivityRecordId = $(if ($Closure) { $Closure.RecordId })
        }
        if ($ExternalExecutable) { $row.ExternalExecutable = $ExternalExecutable }
        $descendantStarts.Add($row)
    }
    $startupDescendantExits = [Collections.Generic.List[object]]::new()
    $matchesParentSequence = {
        param($Parent, $Fields)
        $sequence = [string]$Fields['ParentProcessSequenceNumber']
        if (!$sequence -or $sequence -ceq '0' -or $sequence -ceq $Parent['Sequence']) { return $true }
        $result.UnmatchedParentSequences++
        return $false
    }
    $matchesProcessStop = {
        param($Record, $Fields, [DateTime] $Time)
        $sequence = [string]$Fields['ProcessSequenceNumber']
        $created = [string]$Fields['CreateTime']
        return $Time -ge $Record.TraceTime -and
            (!$sequence -or !$Record.Sequence -or $sequence -ceq $Record.Sequence) -and
            (!$created -or !$Record.CreateTime -or $created -ceq $Record.CreateTime)
    }
    $threadOwners = [Collections.Generic.Dictionary[uint32,uint32]]::new()
    $otherThreadOwners = [Collections.Generic.Dictionary[uint32,uint32]]::new()
    $sources = [Collections.Generic.HashSet[string]]::new()
    $componentIndex = Get-AppTraceComponentIndex -Directory $InstallationDirectory -Components $Components
    $observed = @{}
    $comClassLookups = @{}
    $machineRegistryOpenDenials = @{}
    $comClassPath = '\A\\Registry\\(?:Machine\\Software\\Classes|(?<User>User)\\S-[0-9-]+(?:_Classes|\\Software\\Classes))' +
        '\\(?:(?<Wow>Wow6432Node)\\)?CLSID\\(?<Id>\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\})(?:\\(?<Subkey>[^\\]*)|\z)'
    $comActivationKeys = @{}
    foreach ($name in 'InprocServer32', 'InprocHandler32', 'LocalServer32', 'TreatAs', 'AutoTreatAs') {
        $comActivationKeys[$name] = $name
    }
    $childExecutables = @{}
    $unattributedChildStarts = 0
    $openFiles = @{}
    $fileNames = @{}
    $pendingFileOperations = @{}
    $pendingDescendantOpens = @{}
    $descendantOpenFailures = [Collections.Generic.List[object]]::new()
    $fileOperationCounts = @{}
    $documentOperationCounts = @{}
    $documentSessions = @{}
    $firstOrdinaryDocumentFailure = $null
    $ordinaryDocumentCompletions = @{ Observed = [Collections.Generic.List[object]]::new(); Omitted = 0 }
    $fileOperationFailures = @{}
    $fileOperations = @{ 12 = 'Create'; 15 = 'Read'; 16 = 'Write'; 22 = 'QueryInformation'; 30 = 'Create' }
    $rememberFileName = {
        param([string] $Key, [string] $Name, [string] $Source)
        if (!$Key -or !$Name) { return }
        $prior = $fileNames[$Key]
        if ($null -ne $prior) {
            if ($prior.Name -ine $Name) { $prior.Name = '' }
            elseif ($Source -ceq 'NameCreate') { $prior.Source = $Source }
        } elseif ($fileNames.Count -lt 4096) {
            $fileNames[$Key] = @{ Name = $Name; Source = $Source }
        } else { $result.DroppedFileKeys++ }
    }
    $countRequest = {
        param([hashtable] $Counts, [string] $Operation)
        if (!$Counts.ContainsKey($Operation)) {
            $Counts[$Operation] = [ordered]@{
                Operation = $Operation; Requested = 0; Completed = 0;
                StatusSuccess = 0; OtherNonErrorStatus = 0; ErrorsOrWarnings = 0
            }
        }
        $row = $Counts[$Operation]
        $row.Requested++
        return $row
    }
    try {
        Get-WinEvent -Path $trace.FullName -Oldest -ErrorAction Stop | ForEach-Object {
            $event = $_
            if (!$event.TimeCreated) { return }
            $eventUtc = $event.TimeCreated.ToUniversalTime()
            if ($eventUtc -lt $startUtc -or $eventUtc -gt $endUtc) { return }
            $provider = $event.ProviderName
            if ($provider -eq 'Microsoft-Windows-Security-Mitigations') {
                $null = $sources.Add($provider)
                if ($event.Id -notin @(3, 4)) { return }
                $fields = Get-KernelEventFields $event
                $caller = $fields['CallingProcessId'] -as [uint32]
                if (!$caller) { return }
                $observation = $activeDescendants[$caller]
                if (!$observation -and $active.Contains($caller)) { $observation = $processStarts[$caller] }
                if (!$observation -or $eventUtc -lt $observation.TraceTime.ToUniversalTime()) { return }
                $created = & $readCreationFileTime $fields['CallingProcessCreateTime']
                if (!$created -or $created -ne (& $readCreationFileTime $observation.CreateTime)) { return }
                $root = if ($observation.RootProcessId) { $observation.RootProcessId } else { $caller }
                $closure = $closuresByProcess[$root]
                if (!$StartupPid -and (!$closure -or $eventUtc -gt $closure.ClosedUtc)) { return }
                if ($childProcessMitigations.Count -ge 128) { $result.DroppedChildProcessMitigations++; return }
                $childImage = [string]$fields['ChildImagePathName']
                $childProcessMitigations.Add([ordered]@{
                    ProcessId = $caller; RootProcessId = $root; ProcessStartOrdinal = $observation.StartOrdinal
                    WorkspaceActivityRecordId = $(if ($closure) { $closure.RecordId })
                    Outcome = $(if ($event.Id -eq 4) { 'Blocked' } else { 'AuditOnly' })
                    ChildRelativePath = $(if ($childImage -and $componentIndex.ContainsKey($childImage) -and
                        $componentIndex[$childImage].Kind -ceq 'Executable') { $componentIndex[$childImage].RelativePath })
                })
                return
            }
            if ($provider -notin @('Microsoft-Windows-Kernel-Process', 'Microsoft-Windows-Kernel-File', 'Microsoft-Windows-Kernel-Registry', 'Microsoft-Windows-Kernel-Network')) { return }
            if ($StartupPid -and $provider -notin @('Microsoft-Windows-Kernel-Process', 'Microsoft-Windows-Kernel-Registry') -and
                (!$baseline -or $provider -ne 'Microsoft-Windows-Kernel-File')) { return }
            $null = $sources.Add($provider)
            if ($provider -eq 'Microsoft-Windows-Kernel-Process') {
                if ($event.Id -notin @(1, 2, 3, 4, 5)) { return }
                if ($StartupPid -and !$baseline -and $event.Id -in @(3, 4)) { return }
                $fields = Get-KernelEventFields $event
                $process = [uint32]$fields['ProcessID']
                if ($event.Id -eq 1) { $processStartOrdinal++ }
                if ($enrollmentClaims.Count -and $event.Id -eq 1) {
                    $activeEnrollments.Remove($process)
                    $created = & $readCreationFileTime $fields['CreateTime']
                    if ($created) {
                        $key = "$process/$created"
                        $time = $event.TimeCreated.ToUniversalTime()
                        if ($enrollmentRoots.ContainsKey($key)) { $enrollmentRoots[$key] = $time }
                        $claim = $enrollmentClaims[$key]
                        if ($claim -and $time -le $claim.At) {
                            $image = [string]$fields['ImageName']
                            $matchedEnrollments[$key] = @{
                                At = $claim.At; RootKey = $claim.RootKey; Closure = $claim.Closure
                                Sequence = [string]$fields['ProcessSequenceNumber']; CreateTime = [string]$fields['CreateTime']
                                TraceTime = $event.TimeCreated; StartOrdinal = $processStartOrdinal
                                RelativePath = $(if ($image -and $componentIndex.ContainsKey($image) -and
                                    $componentIndex[$image].Kind -ceq 'Executable') { $componentIndex[$image].RelativePath })
                                Row = [ordered]@{
                                    ProcessId = $process; ParentProcessId = ($fields['ParentProcessID'] -as [uint32])
                                    ProcessCreated = [string]$created; ProcessStartOrdinal = $processStartOrdinal
                                    ImageName = ($image -split '[\\/]')[-1]
                                    RootProcessId = $claim.Audit.RootProcessId; RootCreated = $claim.Audit.RootCreated
                                    EnrollmentRecordId = $claim.Audit.RecordId; WorkspaceActivityRecordId = $claim.Closure.RecordId
                                }
                            }
                            $activeEnrollments[$process] = $matchedEnrollments[$key]
                            # Withhold repeated start events that claim the same process lifetime.
                            $enrollmentClaims[$key] = $null
                        } elseif ($matchedEnrollments.ContainsKey($key)) {
                            $matchedEnrollments.Remove($key)
                        }
                    }
                } elseif ($event.Id -eq 2 -and $activeEnrollments.ContainsKey($process)) {
                    if (& $matchesProcessStop $activeEnrollments[$process] $fields $event.TimeCreated) {
                        $activeEnrollments.Remove($process)
                    }
                }
                if ($event.Id -in @(3, 4)) {
                    $thread = [uint32]$fields['ThreadID']
                    if (!$thread) { return }
                    if ($event.Id -eq 3) {
                        $null = $threadOwners.Remove($thread)
                        $null = $otherThreadOwners.Remove($thread)
                        $owners = if ($fileActors.Contains($process)) { $threadOwners } else { $otherThreadOwners }
                        if ($owners.Count -lt 4096) { $owners.Add($thread, $process) }
                        else { $result.DroppedThreads++ }
                    } elseif ($threadOwners.ContainsKey($thread) -and $threadOwners[$thread] -eq $process) {
                        $null = $threadOwners.Remove($thread)
                    } elseif ($otherThreadOwners.ContainsKey($thread) -and $otherThreadOwners[$thread] -eq $process) {
                        $null = $otherThreadOwners.Remove($thread)
                    }
                    return
                }
                if (-not $selected.Contains($process)) {
                    if ($event.Id -eq 2 -and $activeDescendants.ContainsKey($process)) {
                        $descendant = $activeDescendants[$process]
                        if (& $matchesProcessStop $descendant $fields $event.TimeCreated) {
                            $activeDescendants.Remove($process)
                            if ($baseline) { $null = $fileActors.Remove($process) }
                            $exit = $fields['ExitCode'] -as [uint32]
                            $matchingIdentity = ($descendant.Sequence -and $fields['ProcessSequenceNumber']) -or
                                ($descendant.CreateTime -and $fields['CreateTime'])
                            if ($StartupPid -and $matchingIdentity -and $null -ne $exit) {
                                if ($startupDescendantExits.Count -lt 256) {
                                    $startupDescendantExits.Add([ordered]@{
                                        ProcessId = $process
                                        ProcessStartOrdinal = $descendant.StartOrdinal
                                        ParentProcessId = $descendant.ParentProcessId
                                        RelativePath = $descendant.RelativePath
                                        ExitCode = '0x{0:X8}' -f $exit
                                        LifetimeMs = [Math]::Round(($event.TimeCreated - $descendant.TraceTime).TotalMilliseconds)
                                    })
                                } else { $result.DroppedStartupDescendantExits++ }
                            }
                        }
                        return
                    }
                    if ($event.Id -ne 1 -or !$process) { return }
                    if ($requireUniqueDescendantPids -and $descendantsSeen.Contains($process)) {
                        if ($baseline) { $null = $fileActors.Remove($process) }
                        $activeDescendants.Remove($process)
                        $result.ReusedPids++
                        return
                    }
                    $parent = $fields['ParentProcessID'] -as [uint32]
                    $activeDescendants.Remove($process)
                    if ($parent -and ($active.Contains($parent) -or $activeDescendants.ContainsKey($parent))) {
                        $parentObservation = $activeDescendants[$parent]
                        if (!$parentObservation) { $parentObservation = $processStarts[$parent] }
                        if (!(& $matchesParentSequence $parentObservation $fields)) { return }
                        $parentRoot = $parentObservation['RootProcessId']
                        if (!$parentRoot -and $helpers.Contains($parent)) { return }
                        $root = if ($parentRoot) { $parentRoot } else { $parent }
                        $closure = $closuresByProcess[$root]
                        if ($closure -and $event.TimeCreated.ToUniversalTime() -gt $closure.ClosedUtc) { return }
                        $imageName = [string]$fields['ImageName']
                        $relativePath = if ($imageName -and $componentIndex.ContainsKey($imageName) -and
                            $componentIndex[$imageName].Kind -ceq 'Executable') { $componentIndex[$imageName].RelativePath }
                            else { $null }
                        $external = if (!$relativePath -and $imageName -and $ExternalExecutableIndex) { $ExternalExecutableIndex[$imageName] }
                        if ($StartupPid) { $result.StartupDescendantStarts++ }
                        if ($activeDescendants.Count -lt 256 -and
                            (!$requireUniqueDescendantPids -or $descendantsSeen.Count -lt 256) -and
                            ($StartupPid -or $descendantStarts.Count -lt 256)) {
                            $activeDescendants[$process] = @{
                                StartOrdinal = $processStartOrdinal
                                Sequence = [string]$fields['ProcessSequenceNumber']
                                CreateTime = [string]$fields['CreateTime']
                                TraceTime = $event.TimeCreated
                                ParentProcessId = $parent
                                RootProcessId = $root
                                RelativePath = $relativePath
                            }
                            if ($descendantStarts.Count -lt 256) {
                                & $recordDescendantStart $process $parent $root $relativePath $closure $false $processStartOrdinal $external
                            } else {
                                $result.DroppedDescendantStarts++
                            }
                            if ($requireUniqueDescendantPids) { $null = $descendantsSeen.Add($process) }
                            # Only the ordinary control follows descendant file activity.
                            if ($baseline) { $null = $fileActors.Add($process) }
                        } else {
                            if ($StartupPid) { $result.DroppedStartupDescendants++ }
                            $result.DroppedDescendantStarts++
                        }
                        if ($relativePath) {
                            $childExecutables[$relativePath] = 1 + [int]$childExecutables[$relativePath]
                        } elseif (!$external) { $unattributedChildStarts++ }
                    }
                    return
                }
                $role = $null
                if ($event.Id -eq 1) {
                    $helperAudit = $helperAudits[$process]
                    if ($helperAudit -and !$seen.Contains($process)) {
                        $root = $helperAudit.Closure.RootProcessId
                        $time = $event.TimeCreated.ToUniversalTime()
                        if (!$active.Contains($root) -or $time -lt $processStarts[$root].TraceTime.ToUniversalTime() -or
                            $time -gt $helperAudit.TimeUtc) { return }
                    }
                    if ($seen.Add($process)) {
                        $imageName = [string]$fields['ImageName']
                        if ($StartupPid -and (-not $componentIndex.ContainsKey($imageName) -or
                            $componentIndex[$imageName].RelativePath -ine $StartupImage)) { return }
                        $null = $active.Add($process)
                        # A startup audit supplies process evidence independently of provider file activity.
                        if (!$helperAudit) { $null = $fileActors.Add($process) }
                        $processStarts[$process] = @{
                            StartOrdinal = $processStartOrdinal
                            Sequence = [string]$fields['ProcessSequenceNumber']
                            CreateTime = [string]$fields['CreateTime']
                            TraceTime = $event.TimeCreated
                        }
                        $result.SeenProcesses++
                        if ($helpers.Contains($process)) {
                            $role = 'workspace-helper'
                            $parent = $fields['ParentProcessID'] -as [uint32]
                            $helperClosure = $closuresByProcess[$process]
                            $relativePath = if ($imageName -and $componentIndex.ContainsKey($imageName) -and
                                $componentIndex[$imageName].Kind -ceq 'Executable') { $componentIndex[$imageName].RelativePath }
                            $processStarts[$process].RelativePath = $relativePath
                            if ($helperClosure -and $event.TimeCreated.ToUniversalTime() -le $helperClosure.ClosedUtc) {
                                $processStarts[$process].RootProcessId = $helperClosure.RootProcessId
                                if ($brokerRecordedHelperStarts.Count -lt 256) {
                                    $brokerRecordedHelperStarts.Add([ordered]@{
                                        ProcessId = $process
                                        ParentProcessId = $parent
                                        RootProcessId = $helperClosure.RootProcessId
                                        ProcessStartOrdinal = $processStartOrdinal
                                        RelativePath = $relativePath
                                        WorkspaceActivityRecordId = $helperClosure.RecordId
                                        HelperStartRecordId = $(if ($helperAudit) { $helperAudit.RecordId })
                                    })
                                } else { $result.DroppedBrokerRecordedHelperStarts++ }
                            }
                            if (!$StartupPid -and $parent -and $parent -ne $process -and
                                ($active.Contains($parent) -or $activeDescendants.ContainsKey($parent))) {
                                $parentObservation = $activeDescendants[$parent]
                                if (!$parentObservation) { $parentObservation = $processStarts[$parent] }
                                $parentRoot = $parentObservation['RootProcessId']
                                $root = if ($parentRoot) { $parentRoot } else { $parent }
                                $closure = $closuresByProcess[$root]
                                if ($closure -and $helperClosure -and $closure.RecordId -eq $helperClosure.RecordId -and
                                    $event.TimeCreated.ToUniversalTime() -le $closure.ClosedUtc -and
                                    (& $matchesParentSequence $parentObservation $fields)) {
                                    if ($descendantStarts.Count -lt 256) {
                                        & $recordDescendantStart $process $parent $root $relativePath $closure $true $processStartOrdinal
                                    } else { $result.DroppedDescendantStarts++ }
                                }
                            }
                        }
                    }
                    else {
                        $null = $active.Remove($process)
                        $activeDescendants.Remove($process)
                        $null = $fileActors.Remove($process)
                        $result.ReusedPids++
                    }
                } elseif ($event.Id -eq 2) {
                    if (!$active.Contains($process)) { return }
                    $startRecord = $processStarts[$process]
                    if (!(& $matchesProcessStop $startRecord $fields $event.TimeCreated)) {
                        $result.UnmatchedProcessStops++
                        return
                    }
                    $null = $active.Remove($process)
                    $activeDescendants.Remove($process)
                    $null = $fileActors.Remove($process)
                    $exit = $fields['ExitCode'] -as [uint32]
                    if ($null -ne $exit) {
                        $processExits[$process] = [ordered]@{
                            ProcessId = $process
                            ProcessStartOrdinal = $startRecord.StartOrdinal
                            Role = $(if ($helpers.Contains($process)) { 'workspace-helper' } else { 'application' })
                            ExitCode = '0x{0:X8}' -f $exit
                            LifetimeMs = [Math]::Round(($event.TimeCreated - $startRecord.TraceTime).TotalMilliseconds)
                        }
                    }
                }
                elseif ($active.Contains($process)) { $result.ImageLoads++; $role = 'loaded-module' }
                if ($role -and $fields['ImageName'] -and $componentIndex.ContainsKey($fields['ImageName'])) {
                    $component = $componentIndex[$fields['ImageName']]
                    if (($role -ceq 'loaded-module' -and $component.Kind -ceq 'Module') -or
                        ($role -ceq 'workspace-helper' -and $component.Kind -ceq 'Executable')) {
                        $observed["$role/$($component.RelativePath)"] = [ordered]@{
                            Role = $role; RelativePath = $component.RelativePath
                        }
                    }
                }
            } elseif ($provider -eq 'Microsoft-Windows-Kernel-Network') {
                if ($event.Id -in @(12, 16, 28, 32)) {
                    $fields = Get-KernelEventFields $event
                    if ($active.Contains([uint32]$fields['PID'])) { $result.NetworkConnects++ }
                }
            } elseif ($provider -eq 'Microsoft-Windows-Kernel-File') {
                $operation = $fileOperations[[int]$event.Id]
                $watchCompletion = $workspacePrefixes.Count -gt 0 -and $event.Id -ge 12 -and $event.Id -le 34
                if (!$watchCompletion -and $event.Id -notin @(10, 11, 12, 14, 15, 16, 18, 19, 21, 22, 26, 27, 29, 30)) { return }
                if ($event.Id -eq 24 -and $pendingFileOperations.Count -eq 0 -and $pendingDescendantOpens.Count -eq 0) { return }
                $nameEvent = $event.Id -in @(10, 11, 18, 19, 26, 27, 29)
                $process = [uint32]$event.ProcessId
                $descendantCreate = $operation -ceq 'Create' -and $activeDescendants.ContainsKey($process)
                $mayHaveIssuingThread = ($event.Id -eq 16 -or ($watchCompletion -and $operation)) -and
                    ($threadOwners.Count -gt 0 -or $otherThreadOwners.Count -gt 0)
                if (-not $nameEvent -and $event.Id -ne 14 -and -not $mayHaveIssuingThread -and !$descendantCreate -and
                    !$fileActors.Contains($process) -and (!$watchCompletion -or
                        ($pendingFileOperations.Count -eq 0 -and $pendingDescendantOpens.Count -eq 0))) { return }
                $fields = Get-KernelEventFields $event
                $operationProcess = $process
                if ($mayHaveIssuingThread) {
                    $thread = [uint32]$(if ($fields.ContainsKey('IssuingThreadId')) { $fields['IssuingThreadId'] } else { $fields['ThreadId'] })
                    $issuer = [uint32]0
                    $hasIssuer = $threadOwners.TryGetValue($thread, [ref]$issuer) -or
                        $otherThreadOwners.TryGetValue($thread, [ref]$issuer)
                    if ($hasIssuer -and $process -ne $issuer) {
                        $operationProcess = $issuer
                        if ($event.Id -eq 16) {
                            $process = $issuer
                            if ($fileActors.Contains($process)) { $result.IssuingThreadWrites++ }
                        }
                    }
                }
                $fileObject = [string]$fields['FileObject']
                if ($fileObject -match '\A(?:0x)?0+\z') { $fileObject = '' }
                $fileKey = [string]$fields['FileKey']
                if ($fileKey -match '\A(?:0x)?0+\z') { $fileKey = '' }
                if ($watchCompletion -and $fields['Irp'] -match '\A0x(?!0+\z)[0-9a-f]{1,16}\z') {
                    $request = [string]$fields['Irp']
                    $pending = $pendingFileOperations[$request]
                    if ($pending) { $pendingFileOperations.Remove($request) }
                    $descendantOpen = $pendingDescendantOpens[$request]
                    if ($descendantOpen) { $pendingDescendantOpens.Remove($request) }
                    if ($event.Id -eq 24) {
                        if ($pending -or $descendantOpen) {
                            $rawStatus = [string]$fields['Status']
                            $status = if ($rawStatus -match '\A0x([0-9a-f]{1,8})\z') { [Convert]::ToUInt32($Matches[1], 16) }
                                elseif ($rawStatus -match '\A[0-9]{1,10}\z') { $rawStatus -as [uint32] }
                                elseif ($rawStatus -match '\A-[0-9]{1,10}\z') {
                                    $signed = $rawStatus -as [int]
                                    if ($null -ne $signed) { [BitConverter]::ToUInt32([BitConverter]::GetBytes($signed), 0) }
                                }
                            if ($null -eq $status) { return }
                            if ($descendantOpen -and $status -ge 2147483648 -and
                                $event.TimeCreated.ToUniversalTime() -le $descendantOpen.Closure.ClosedUtc) {
                                if ($descendantOpenFailures.Count -lt 64) {
                                    $descendantOpenFailures.Add([ordered]@{
                                        ProcessId = $descendantOpen.ProcessId
                                        ParentProcessId = $descendantOpen.ParentProcessId
                                        RootProcessId = $descendantOpen.Closure.RootProcessId
                                        WorkspaceActivityRecordId = $descendantOpen.Closure.RecordId
                                        Status = '0x{0:X8}' -f $status
                                    })
                                } else { $result.DroppedDescendantOpenDiagnostics++ }
                            }
                            if (!$pending) { return }
                            if (!$pending.IsControl) { $result.CompletedWorkspaceFileOperations++ }
                            $completedCounts = $pending.Counts
                            $session = $pending.Session
                            $completedInSession = $session -and $event.TimeCreated.ToUniversalTime() -le $session.ClosedUtc
                            if ($completedInSession) {
                                $completedCounts += $pending.SessionCounts
                            }
                            foreach ($counts in $completedCounts) {
                                $counts.Completed++
                                if ($status -eq 0) { $counts.StatusSuccess++ }
                                elseif ($status -lt 2147483648) { $counts.OtherNonErrorStatus++ }
                                else { $counts.ErrorsOrWarnings++ }
                            }
                            $documentCompletions = $null
                            $documentOperation = $null
                            if ($completedInSession) {
                                $documentCompletions = $pending.DocumentEvidence.Completions
                                $documentOperation = $pending.SessionCounts.Operation
                            } elseif ($pending.OrdinaryDocumentOperation) {
                                $documentCompletions = $ordinaryDocumentCompletions
                                $documentOperation = $pending.OrdinaryDocumentOperation
                            }
                            if ($documentCompletions -or $status -ge 2147483648) { $code = '0x{0:X8}' -f $status }
                            if ($documentCompletions) {
                                if ($documentCompletions.Observed.Count -lt 64) {
                                    $documentCompletions.Observed.Add([ordered]@{
                                        Operation = $documentOperation; Status = $code; ProcessId = $pending.ProcessId
                                    })
                                } else { $documentCompletions.Omitted++ }
                            }
                            if ($status -ge 2147483648) {
                                if ($completedInSession -and !$pending.DocumentEvidence.FirstFailure) {
                                    $pending.DocumentEvidence.FirstFailure = [ordered]@{ Operation = $pending.SessionCounts.Operation; Status = $code }
                                }
                                if ($pending.OrdinaryDocumentOperation -and !$firstOrdinaryDocumentFailure) {
                                    $firstOrdinaryDocumentFailure = [ordered]@{ Operation = $pending.OrdinaryDocumentOperation; Status = $code }
                                }
                                if (!$pending.IsControl) {
                                    $failure = "$($pending.Operation)/$code"
                                    if ($fileOperationFailures.ContainsKey($failure)) { $fileOperationFailures[$failure].Count++ }
                                    elseif ($fileOperationFailures.Count -lt 64) {
                                        $fileOperationFailures[$failure] = [ordered]@{ Operation = $pending.Operation; Status = $code; Count = 1 }
                                    } else { $result.DroppedFileOperationDiagnostics++ }
                                }
                            }
                        }
                        return
                    }
                    if (!$pending -and !$descendantOpen -and !$baseline -and $operation -ceq 'Create' -and
                        !$fileActors.Contains($operationProcess)) {
                        $descendant = $activeDescendants[$operationProcess]
                        if ($descendant) {
                            $closure = $closuresByProcess[$descendant.RootProcessId]
                            if ($closure -and $event.TimeCreated.ToUniversalTime() -le $closure.ClosedUtc) {
                                $resolved = ConvertTo-WorkspaceTracePath $fields['FileName']
                                if ($resolved -and $traceDocuments.Contains("$($resolved.Namespace):$($resolved.Path)")) {
                                    if ($pendingDescendantOpens.Count -lt 256) {
                                        $pendingDescendantOpens[$request] = @{
                                            ProcessId = $operationProcess; ParentProcessId = $descendant.ParentProcessId; Closure = $closure
                                        }
                                    } else { $result.DroppedDescendantOpenDiagnostics++ }
                                }
                            }
                        }
                    }
                    if ($pending) { $result.DroppedFileOperationDiagnostics++ }
                    elseif ($operation -and $fileActors.Contains($operationProcess)) {
                        $open = $openFiles[$fileObject]
                        $operationPath = if ($fields['FileName']) { $fields['FileName'] }
                            elseif ($open -and $open.ProcessId -eq $operationProcess) { $open.Name }
                            elseif ($fileKey -and $fileNames.ContainsKey($fileKey)) { $fileNames[$fileKey].Name }
                        $resolved = ConvertTo-WorkspaceTracePath $operationPath
                        $key = if ($resolved) { "$($resolved.Namespace):$($resolved.Path)" } else { '' }
                        $isControl = $controlDocuments.Contains($key)
                        $prefixes = if ($isControl) { $controlPrefixes } else { $workspacePrefixes }
                        foreach ($prefix in $prefixes) {
                            if ($resolved -and $prefix.Namespace -ceq $resolved.Namespace -and
                                $resolved.Path.StartsWith($prefix.Path, [StringComparison]::OrdinalIgnoreCase)) {
                                if ($pendingFileOperations.Count -lt 4096) {
                                    $ioFlags = $fields['IOFlags'] -as [uint32]
                                    $category = if ($operation -ceq 'Read' -and $null -ne $ioFlags -and ($ioFlags -band 2)) { 'PagingRead' }
                                        else { $operation }
                                    $counts = @()
                                    if (!$isControl) { $counts = @(& $countRequest $fileOperationCounts $category) }
                                    $pending = @{ Operation = $operation; ProcessId = $operationProcess;
                                        Counts = $counts; Session = $null; SessionCounts = $null;
                                        OrdinaryDocumentOperation = $null; IsControl = $isControl; DocumentEvidence = $null }
                                    $isSelected = $traceDocuments.Contains($key)
                                    if ($isSelected) {
                                        $pending.Counts += & $countRequest $documentOperationCounts $category
                                        if ($baseline) { $pending.OrdinaryDocumentOperation = $category }
                                    }
                                    if ($isSelected -or $isControl) {
                                        $closure = $closuresByProcess[$operationProcess]
                                        if ($closure -and $event.TimeCreated.ToUniversalTime() -le $closure.ClosedUtc) {
                                            $pending.DocumentEvidence = if ($isControl) { $closure.Control } else { $closure }
                                            $pending.SessionCounts = & $countRequest $pending.DocumentEvidence.Operations $category
                                            $pending.Session = $closure
                                            $documentSessions[$closure.RecordId] = $closure
                                        }
                                    }
                                    $pendingFileOperations[$request] = $pending
                                } else { $result.DroppedFileOperationDiagnostics++ }
                                break
                            }
                        }
                    }
                }
                if (-not $nameEvent -and $event.Id -ne 14 -and !$fileActors.Contains($process)) { return }
                if ($nameEvent) {
                    if ($event.Id -eq 10) {
                        & $rememberFileName $fileKey ([string]$fields['FileName']) 'NameCreate'
                    } else {
                        if ($fileKey) { $fileNames.Remove($fileKey) }
                        if ($fileObject) { $openFiles.Remove($fileObject) }
                    }
                    return
                }
                if ($event.Id -in @(12, 30)) {
                    if (!$fileObject) { return }
                    $openFiles.Remove($fileObject)
                    if (!$fields['FileName']) { return }
                    if ($openFiles.Count -ge 4096) { $result.DroppedFileIdentities++; return }
                    $openFiles[$fileObject] = @{ ProcessId = $process; Name = [string]$fields['FileName'] }
                } elseif ($event.Id -eq 14) {
                    if ($fileKey -and $fileNames.ContainsKey($fileKey) -and $fileNames[$fileKey].Source -ceq 'Open') {
                        $fileNames.Remove($fileKey)
                    }
                    if ($fileObject) { $openFiles.Remove($fileObject) }
                } else {
                    $open = $openFiles[$fileObject]
                    $file = if ($null -ne $open -and $open.ProcessId -eq $process) { $open.Name }
                    if ($file -and $fileKey) { & $rememberFileName $fileKey $file 'Open' }
                    if ($event.Id -ne 16) { return }
                    $result.FileWrites++
                    # Kernel file events carry IRP flags. IRP_PAGING_IO is 0x00000002.
                    $ioFlags = $fields['IOFlags'] -as [uint32]
                    $paging = $null -ne $ioFlags -and ($ioFlags -band 2) -ne 0
                    if ($paging) { $result.PagingWrites++ }
                    if (-not $file -and $fileKey -and $fileNames.ContainsKey($fileKey) -and $fileNames[$fileKey].Name) {
                        $file = $fileNames[$fileKey].Name
                        if ($fileNames[$fileKey].Source -ceq 'Open') { $result.FileKeyOpenWrites++ }
                        else { $result.FileKeyNameWrites++ }
                    }
                    $resolved = ConvertTo-WorkspaceTracePath $file
                    $sameNamespace = @($workspacePrefixes | Where-Object { $resolved -and $_.Namespace -ceq $resolved.Namespace })
                    if ($sameNamespace.Count -eq 0) {
                        $result.UnresolvedWrites++
                        if (!$file) { $result.UnresolvedWithoutName++ }
                        else { $result.UnresolvedNamespace++ }
                        if ($paging) { $result.UnresolvedPagingWrites++ }
                        return
                    }
                    foreach ($prefix in $sameNamespace) {
                        if ($resolved.Path.StartsWith($prefix.Path, [StringComparison]::OrdinalIgnoreCase)) { $result.WritesInWorkspace++; return }
                    }
                    $result.WritesOutsideWorkspace++
                }
            } elseif ($provider -eq 'Microsoft-Windows-Kernel-Registry') {
                $process = [uint32]$event.ProcessId
                if ($active.Contains($process)) { $result.RegistryEvents++ }
                if ($event.Id -ne 2) { return }
                $parentObservation = $activeDescendants[$process]
                $enrollment = $null
                if ($parentObservation) {
                    $startRecord = $parentObservation
                    $closure = $closuresByProcess[$parentObservation.RootProcessId]
                } elseif ($active.Contains($process)) {
                    $startRecord = $processStarts[$process]
                    $closure = $closuresByProcess[$process]
                } else {
                    $enrollment = $activeEnrollments[$process]
                    if (!$enrollment) { return }
                    $rootStart = $enrollmentRoots[$enrollment.RootKey]
                    if (!$rootStart -or $rootStart -gt $enrollment.At -or
                        $event.TimeCreated.ToUniversalTime() -lt $rootStart) { return }
                    $startRecord = $enrollment
                    $closure = $enrollment.Closure
                }
                if ($event.TimeCreated -lt $startRecord.TraceTime) { return }
                if ($closure -and $event.TimeCreated.ToUniversalTime() -gt $closure.ClosedUtc) { return }
                $fields = Get-KernelEventFields $event
                $key = [string]$fields['RelativeName']
                if (!$key.StartsWith('\') -and $fields['BaseName']) { $key = "$($fields['BaseName'])\$key" }
                $status = $fields['Status'] -as [uint32]
                if ($null -eq $status) { return }
                $rootProcessId = if ($closure) { $closure.RootProcessId }
                    elseif ($parentObservation) { $parentObservation.RootProcessId }
                    elseif (!$helpers.Contains($process)) { $process }
                if ($status -eq 0xC0000022L -and $key.Length -le 1024 -and
                    $key -match '\A\\Registry\\Machine\\Software(?:\\[^\\\x00-\x1f\x7f]+)+\z') {
                    $denialId = "$($startRecord.StartOrdinal)/$key"
                    if ($machineRegistryOpenDenials.ContainsKey($denialId)) {
                        $machineRegistryOpenDenials[$denialId].OpensDenied++
                    } elseif ($machineRegistryOpenDenials.Count -ge 128) {
                        $result.DroppedMachineRegistryOpenDenials++
                    } else {
                        $machineRegistryOpenDenials[$denialId] = [ordered]@{
                            RegistryKey = $key; Status = '0x{0:X8}' -f $status; OpensDenied = 1
                            FirstObservedUtc = $eventUtc.ToString('o')
                            ProcessId = $process; ProcessStartOrdinal = $startRecord.StartOrdinal
                            RelativePath = $startRecord['RelativePath']; RootProcessId = $rootProcessId
                            WorkspaceActivityRecordId = $(if ($closure) { $closure.RecordId } else { $null })
                            EnrollmentRecordId = $(if ($enrollment) { $enrollment.Row.EnrollmentRecordId } else { $null })
                        }
                    }
                }
                if ($key -notmatch $comClassPath) { return }
                $clsid = $Matches.Id.ToLowerInvariant()
                $userRegistry = $Matches.ContainsKey('User')
                $hive = if ($userRegistry) { 'User' } else { 'Machine' }
                $registryPath = if ($Matches.ContainsKey('Wow')) { 'Wow6432Node' } else { 'WithoutWow6432Node' }
                $scopeKey = "$hive/$registryPath"
                $subkey = $Matches['Subkey']
                $keyKind = if ($subkey) { $comActivationKeys[$subkey] }
                $identity = "$($startRecord.StartOrdinal)/$clsid"
                if (!$comClassLookups.ContainsKey($identity)) {
                    if ($comClassLookups.Count -ge 128) { $result.DroppedComClassLookups++; return }
                    $comClassLookups[$identity] = [ordered]@{
                        ProcessId = $process; ClassId = $clsid; Opens = 0; OtherStatuses = 0; FirstOtherStatus = $null
                        ProcessStartOrdinal = $startRecord.StartOrdinal; RelativePath = $startRecord['RelativePath']
                        RootProcessId = $rootProcessId
                        WorkspaceActivityRecordId = $(if ($closure) { $closure.RecordId })
                        EnrollmentRecordId = $(if ($enrollment) { $enrollment.Row.EnrollmentRecordId })
                        UserRegistryOpens = 0; UserRegistryOtherStatuses = 0
                        ActivationKeyLookups = @{}; RegistryScopes = @{}
                    }
                }
                $lookup = $comClassLookups[$identity]
                $observations = @($lookup)
                if ($keyKind) {
                    if (!$lookup.ActivationKeyLookups.ContainsKey($keyKind)) {
                        $lookup.ActivationKeyLookups[$keyKind] = [ordered]@{
                            RegistryKey = $keyKind; Opens = 0; OtherStatuses = 0; FirstOtherStatus = $null
                            UserRegistryOpens = 0; UserRegistryOtherStatuses = 0; RegistryScopes = @{}
                        }
                    }
                    $observations += $lookup.ActivationKeyLookups[$keyKind]
                }
                foreach ($observation in $observations) {
                    if (!$observation.RegistryScopes.ContainsKey($scopeKey)) {
                        $observation.RegistryScopes[$scopeKey] = [ordered]@{
                            Hive = $hive; RegistryPath = $registryPath
                            Opens = 0; OtherStatuses = 0; FirstOtherStatus = $null
                        }
                    }
                    $scope = $observation.RegistryScopes[$scopeKey]
                    if ($status -eq 0) {
                        $observation.Opens++
                        $scope.Opens++
                        if ($userRegistry) { $observation.UserRegistryOpens++ }
                    } else {
                        $observation.OtherStatuses++
                        $scope.OtherStatuses++
                        if ($userRegistry) { $observation.UserRegistryOtherStatuses++ }
                        if (!$observation.FirstOtherStatus) { $observation.FirstOtherStatus = '0x{0:X8}' -f $status }
                        if (!$scope.FirstOtherStatus) { $scope.FirstOtherStatus = '0x{0:X8}' -f $status }
                    }
                }
            }
        }
        if ($result.ReusedPids -gt 0) {
            $result.Status = 'Process ID reuse detected. Use a narrower capture before drawing conclusions.'
            $result.CompletedWorkspaceFileOperations = 0
        }
        elseif ($result.SeenProcesses -gt 0) {
            $result.Status = 'Observed events after a matching process start'
            $result.ObservedComponents = @($observed.Values | Sort-Object Role, RelativePath)
            $result.ObservedChildExecutables = @(foreach ($relativePath in $childExecutables.Keys | Sort-Object) {
                [ordered]@{ RelativePath = $relativePath; Starts = $childExecutables[$relativePath] }
            })
            $result.UnattributedChildStarts = $unattributedChildStarts
            $result.ObservedDescendantStarts = $descendantStarts.ToArray()
            $result.ObservedChildProcessMitigations = $childProcessMitigations.ToArray()
            $result.ObservedDescendantOpenFailures = $descendantOpenFailures.ToArray()
            $result.BrokerRecordedHelperStarts = $brokerRecordedHelperStarts.ToArray()
            $result.BrokerRecordedProcessEnrollments = @(foreach ($match in $matchedEnrollments.Values | Sort-Object { $_.Row.EnrollmentRecordId }) {
                $rootStart = $enrollmentRoots[$match.RootKey]
                if ($rootStart -and $rootStart -le $match.At) { $match.Row }
            })
            $verifiedEnrollmentRecords = [Collections.Generic.HashSet[long]]::new()
            foreach ($row in $result.BrokerRecordedProcessEnrollments) { $null = $verifiedEnrollmentRecords.Add($row.EnrollmentRecordId) }
            $result.ObservedMachineRegistryOpenDenials = @($machineRegistryOpenDenials.Values |
                Where-Object { !$_.EnrollmentRecordId -or $verifiedEnrollmentRecords.Contains($_.EnrollmentRecordId) } |
                Sort-Object { $_.ProcessStartOrdinal }, { $_.RegistryKey })
            $result.ObservedComClassLookups = @(foreach ($lookup in $comClassLookups.Values |
                Sort-Object { $_.ProcessId }, { $_.ProcessStartOrdinal }, { $_.ClassId }) {
                if ($lookup.EnrollmentRecordId -and !$verifiedEnrollmentRecords.Contains($lookup.EnrollmentRecordId)) { continue }
                $lookup.RegistryScopes = @($lookup.RegistryScopes.Values | Sort-Object { $_.Hive }, { $_.RegistryPath })
                $lookup.ActivationKeyLookups = @(foreach ($key in $lookup.ActivationKeyLookups.Values | Sort-Object { $_.RegistryKey }) {
                    $key.RegistryScopes = @($key.RegistryScopes.Values | Sort-Object { $_.Hive }, { $_.RegistryPath })
                    $key
                })
                $lookup
            })
            if ($result.StartupDescendantStarts -gt 0) {
                $result.StartupProcessRecommendation = 'ReviewCompanionWorkspace'
                $result.StartupDescendantExits = $startupDescendantExits.ToArray()
            }
            $result.ObservedProcessExits = @($processExits.Values | Sort-Object { $_.ProcessId })
            $result.WorkspaceFileOperations = @($fileOperationCounts.Values | Sort-Object { $_.Operation })
            $result.SelectedTraceDocumentOperations = @($documentOperationCounts.Values | Sort-Object { $_.Operation })
            $result.FirstOrdinaryDocumentFailure = $firstOrdinaryDocumentFailure
            if ($baseline) { $result.OrdinaryDocumentCompletions = $ordinaryDocumentCompletions }
            $result.SelectedTraceDocumentSessions = @(foreach ($recordId in $documentSessions.Keys | Sort-Object) {
                $closure = $documentSessions[$recordId]
                $row = [ordered]@{
                    Session = $closure.Session
                    WorkspaceActivityRecordId = $closure.RecordId
                    Operations = @($closure.Operations.Values | Sort-Object { $_.Operation })
                    FirstFailure = $closure.FirstFailure
                    Completions = $closure.Completions
                }
                if ($controlDocuments.Count) {
                    $row.Control = [ordered]@{
                        Operations = @($closure.Control.Operations.Values | Sort-Object { $_.Operation })
                        FirstFailure = $closure.Control.FirstFailure
                        Completions = $closure.Control.Completions
                    }
                }
                $row
            })
            $result.WorkspaceFileOperationFailures = @($fileOperationFailures.Values | Sort-Object { $_.Operation }, { $_.Status })
        }
    } catch {
        $result.Status = $_.Exception.Message
        $result.ObservedMachineRegistryOpenDenials = @()
        $result.CompletedWorkspaceFileOperations = 0
        $result.WorkspaceFileOperations = @()
        $result.SelectedTraceDocumentOperations = @()
        $result.FirstOrdinaryDocumentFailure = $null
        $result.OrdinaryDocumentCompletions = $null
        $result.SelectedTraceDocumentSessions = @()
        $result.WorkspaceFileOperationFailures = @()
    }
    $result.Sources = @($sources | Sort-Object)
    return $result
}

function Invoke-MexasafeTraceCommand {
    param([string[]] $Arguments)

    $ErrorActionPreference = 'Continue'
    $output = & (Join-Path $env:SystemRoot 'System32\logman.exe') @Arguments 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "logman $($Arguments[0]) exited $code. $($output -join ' ')" }
}

function Set-ApplicationAnalysisTrace {
    param([string] $Action, [string] $RunId, [string] $Path, [int] $MaximumMiB, [bool] $FileActivityOnly,
        [bool] $ChildProcessMitigations)

    $name = "MexasafeAnalyzer-$RunId"
    if ($Action -eq 'Stop') {
        Invoke-MexasafeTraceCommand @('stop', $name, '-ets')
        return [pscustomobject]@{ TraceName = $name; Stopped = [DateTime]::UtcNow }
    }
    if (-not $Path) { throw 'Starting an analysis trace requires a new ETL path.' }
    $file = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($file -notmatch '\A[A-Za-z]:\\' -or [IO.Path]::GetExtension($file) -ine '.etl' -or (Test-Path -LiteralPath $file)) {
        throw 'Choose a new ETL file on a local drive.'
    }
    $providers = @(
        'Microsoft-Windows-Kernel-Process 0x70 5'
        'Microsoft-Windows-Kernel-File 0x1ef0 5'
    )
    if (!$FileActivityOnly) {
        $providers += 'Microsoft-Windows-Kernel-Registry 0x7304 5', 'Microsoft-Windows-Kernel-Network 0x30 5'
    }
    if ($ChildProcessMitigations) { $providers += 'Microsoft-Windows-Security-Mitigations 0x8000000000000000 5' }
    $configuration = "$file.$([Guid]::NewGuid().ToString('N')).providers"
    $handle = [IO.File]::Open($configuration, 'CreateNew', 'Write', 'None')
    try {
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes(($providers -join "`r`n") + "`r`n")
            $handle.Write($bytes, 0, $bytes.Length)
        } finally { $handle.Dispose() }
        $started = [DateTime]::UtcNow
        $limit = $MaximumMiB.ToString([Globalization.CultureInfo]::InvariantCulture)
        Invoke-MexasafeTraceCommand @('create', 'trace', $name, '-ets', '-o', $file, '-pf', $configuration, '-f', 'bincirc', '-max', $limit, '-nb', '16', '128', '-bs', '64')
        return [pscustomobject]@{ TraceName = $name; Started = $started; Path = $file; MaximumMiB = $MaximumMiB }
    } finally { [IO.File]::Delete($configuration) }
}

function Confirm-ReviewedApplicationProfile {
    param([string] $Scope, [string[]] $Rows, [Drawing.Font] $Font, [string] $InstallerDigest)

    $details = foreach ($row in $Rows) {
        $fields = $row.Split([char]9)
        if ($fields[0] -ceq 'document-profile' -and $fields.Count -eq 8) {
            $access = switch -CaseSensitive ($fields[6]) {
                'view' { 'View only' }
                'view-edit' { 'View and edit' }
                default { $fields[6] }
            }
            "App: $($fields[2])`r`nAccess: $access`r`nExecutable: $($fields[3])"
            "Executable SHA-256: $($fields[4])`r`nPublisher SHA-256: $($fields[5])`r`nEndpoint: $($fields[7])"
        } elseif ($fields[0] -ceq 'document-profile-collection' -and $fields.Count -eq 5) {
            "Protected folder ID: $($fields[3])`r`nFolder key generation: $($fields[4])"
        } elseif ($fields[0] -ceq 'document-profile-workspace-provider' -and $fields.Count -eq 3) {
            "Required workspace provider: $($fields[2])"
        } elseif ($fields[0] -ceq 'document-profile-identity' -and $fields.Count -eq 3 -and $fields[2] -ceq 'companion') {
            'Launch account: Mexasafe companion'
        } elseif ($fields[0] -ceq 'document-profile-isolation' -and $fields.Count -eq 3) {
            "Isolation: $($fields[2])"
        } elseif ($fields[0] -ceq 'document-profile-working-directory' -and $fields.Count -eq 3 -and $fields[2] -ceq 'workspace') {
            'Initial working directory: Protected workspace'
        } elseif ($fields[0] -ceq 'document-profile-workspace-desktop-hooks' -and $fields.Count -eq 3 -and $fields[2] -ceq 'allow') {
            'Windows hooks: Allowed on this app workspace desktop'
        } elseif ($fields[0] -ceq 'document-profile-file-argument' -and $fields.Count -eq 3 -and $fields[2] -ceq 'omit') {
            'Selected file path is omitted from the launch arguments'
        } elseif ($fields[0] -ceq 'document-profile-dependency' -and $fields.Count -in 5, 6) {
            $kind = if ($fields.Count -eq 6) { $fields[5] } else { 'loaded module' }
            $publisher = if ($fields[4] -ceq 'hash-only') { 'Unsigned, exact SHA-256 required' } else { "Publisher SHA-256: $($fields[4])" }
            "Dependency ($kind): $($fields[2])`r`nSHA-256: $($fields[3])`r`n$publisher"
        } elseif ($fields[0] -ceq 'document-profile-workspace-app-helper' -and $fields.Count -eq 5 -and $fields[3] -ceq 'local-com-server') {
            "Start local COM helper $($fields[4]) using profile $($fields[2])"
        } elseif ($fields[0] -ceq 'document-profile-workspace-app-helper' -and $fields.Count -eq 4 -and $fields[3] -ceq 'launcher-successor') {
            "Continue after launcher exit with reviewed profile $($fields[2])"
        } elseif ($fields[0] -ceq 'document-profile-workspace-app-helper' -and $fields.Count -eq 3) {
            "Allow workspace helper profile $($fields[2]) when the app starts it"
        } else {
            $fields -join '  |  '
        }
    }
    if ($InstallerDigest) { $details = @($details) + "Reviewed MSI SHA-256: $InstallerDigest" }
    $confirmation = [Windows.Forms.Form]::new()
    try {
        $confirmation.Text = 'Mexasafe - Confirm app approval'
        $confirmation.Font = $Font
        $confirmation.StartPosition = 'CenterScreen'
        $confirmation.AutoScaleDimensions = [Drawing.SizeF]::new(96, 96)
        $confirmation.AutoScaleMode = 'Dpi'
        $confirmation.FormBorderStyle = 'FixedDialog'
        $confirmation.MaximizeBox = $false
        $confirmation.MinimizeBox = $false
        $confirmation.ClientSize = [Drawing.Size]::new(780, 340)
        $caption = [Windows.Forms.Label]::new()
        $caption.Text = "Review the executable, access, and folder scope before applying the policy.`r`n$Scope"
        $caption.SetBounds(20, 15, 740, 68)
        $confirmation.Controls.Add($caption)
        $policy = [Windows.Forms.TextBox]::new()
        $policy.AccessibleName = 'Reviewed application and folder scope'
        $policy.Multiline = $true
        $policy.ReadOnly = $true
        $policy.WordWrap = $true
        $policy.ScrollBars = 'Vertical'
        $policy.Text = $details -join "`r`n`r`n"
        $policy.SetBounds(20, 88, 740, 185)
        $confirmation.Controls.Add($policy)
        $back = [Windows.Forms.Button]::new()
        $back.Text = 'Back'
        $back.SetBounds(20, 288, 95, 36)
        $back.DialogResult = 'Cancel'
        $confirmation.Controls.Add($back)
        $confirmation.CancelButton = $back
        $confirmation.ActiveControl = $back
        $apply = [Windows.Forms.Button]::new()
        $apply.Text = 'Verify and apply'
        $apply.SetBounds(597, 288, 163, 36)
        $apply.DialogResult = 'OK'
        $confirmation.Controls.Add($apply)
        return $confirmation.ShowDialog() -eq 'OK'
    } finally { $confirmation.Dispose() }
}

function Select-ApplicationReviewScope {
    param([string] $FolderHint, [string] $AccessHint, [Drawing.Font] $Font, [string] $Executable)

    $scope = [Windows.Forms.Form]::new()
    $reviewOptions = [Windows.Forms.ContextMenuStrip]::new()
    $observedSetup = @{ ExecutableDigest = $null }
    try {
        $scope.Text = 'Mexasafe - Folder app access'
        $scope.Font = $Font
        $scope.StartPosition = 'CenterScreen'
        $scope.AutoScaleDimensions = [Drawing.SizeF]::new(96, 96)
        $scope.AutoScaleMode = 'Dpi'
        $scope.FormBorderStyle = 'FixedDialog'
        $scope.MaximizeBox = $false
        $scope.MinimizeBox = $false
        $scope.ClientSize = [Drawing.Size]::new(560, 416)
        $folderLabel = [Windows.Forms.Label]::new()
        $folderLabel.Text = 'Requested protected folder ID'
        $folderLabel.SetBounds(18, 22, 236, 28)
        $scope.Controls.Add($folderLabel)
        $folder = [Windows.Forms.TextBox]::new()
        $folder.AccessibleName = $folderLabel.Text
        $folder.Text = $FolderHint
        $folder.MaxLength = 32
        $folder.SetBounds(252, 18, 292, 28)
        $scope.Controls.Add($folder)
        $accessLabel = [Windows.Forms.Label]::new()
        $accessLabel.Text = 'Requested access'
        $accessLabel.SetBounds(18, 66, 236, 28)
        $scope.Controls.Add($accessLabel)
        $access = [Windows.Forms.ComboBox]::new()
        $access.AccessibleName = $accessLabel.Text
        $access.DropDownStyle = 'DropDownList'
        $access.Items.AddRange([object[]]@('View only', 'View and edit'))
        $access.SelectedIndex = $access.Items.IndexOf($AccessHint)
        $access.SetBounds(252, 62, 292, 28)
        $scope.Controls.Add($access)
        $providerLabel = [Windows.Forms.Label]::new()
        $providerLabel.Text = 'Workspace provider'
        $providerLabel.SetBounds(18, 108, 236, 28)
        $scope.Controls.Add($providerLabel)
        $provider = [Windows.Forms.ComboBox]::new()
        $provider.AccessibleName = $providerLabel.Text
        $provider.DropDownStyle = 'DropDownList'
        $provider.Items.AddRange([object[]]@('Automatic', 'WinFsp loopback', 'WinFsp directory', 'Dokany directory'))
        # ADR 0801: default to the first-release runtime, Contained on a WinFsp directory.
        $provider.SelectedIndex = 2
        $provider.SetBounds(252, 104, 292, 28)
        $scope.Controls.Add($provider)
        $launchLabel = [Windows.Forms.Label]::new()
        $launchLabel.Text = 'Launch account and working folder'
        $launchLabel.SetBounds(18, 150, 236, 40)
        $scope.Controls.Add($launchLabel)
        $launch = [Windows.Forms.ComboBox]::new()
        $launch.AccessibleName = $launchLabel.Text
        $launch.DropDownStyle = 'DropDownList'
        $launch.Items.AddRange([object[]]@('Signed-in account', 'Strict companion account',
            'Strict companion with protected working folder', 'Contained companion account',
            'Contained companion with protected working folder', 'Contained signed-in account (recommended)'))
        $launch.DropDownWidth = 350
        $launch.SelectedIndex = 5
        $launch.SetBounds(252, 146, 292, 28)
        $scope.Controls.Add($launch)
        $omitFile = [Windows.Forms.CheckBox]::new()
        $omitFile.Text = 'Launch without passing the selected file path'
        $omitFile.SetBounds(18, 188, 526, 30)
        $omitFile.Enabled = $false
        $scope.Controls.Add($omitFile)
        $updateFileArgument = {
            $omitFile.Enabled = $provider.SelectedIndex -eq 3 -and $launch.SelectedIndex -in 2, 4
            if (!$omitFile.Enabled) { $omitFile.Checked = $false }
        }
        $provider.add_SelectedIndexChanged($updateFileArgument)
        $launch.add_SelectedIndexChanged($updateFileArgument)
        $access.add_SelectedIndexChanged({
            if ($observedSetup.ExecutableDigest) {
                $observedSetup.ExecutableDigest = $null
                $provider.SelectedIndex = 2
                $launch.SelectedIndex = 5
            }
        })
        $importReview = [Windows.Forms.CheckBox]::new()
        $importReview.Text = 'Select dependencies from an analysis report'
        $importReview.SetBounds(18, 224, 526, 30)
        $scope.Controls.Add($importReview)
        $helperLabel = [Windows.Forms.Label]::new()
        $helperLabel.Text = 'Workspace helpers (ID, ID/ProgID, ID/{CLSID}, or successor:ID)'
        $helperLabel.SetBounds(18, 259, 526, 25)
        $scope.Controls.Add($helperLabel)
        $helpers = [Windows.Forms.TextBox]::new()
        $helpers.AccessibleName = $helperLabel.Text
        $helpers.Multiline = $true
        $helpers.ScrollBars = 'Both'
        $helpers.WordWrap = $false
        $helpers.SetBounds(18, 285, 526, 58)
        $scope.Controls.Add($helpers)
        $cancel = [Windows.Forms.Button]::new()
        $cancel.Text = 'Cancel'
        $cancel.SetBounds(18, 359, 95, 36)
        $cancel.DialogResult = 'Cancel'
        $scope.Controls.Add($cancel)
        $scope.CancelButton = $cancel
        $useAnalysis = [Windows.Forms.Button]::new()
        $useAnalysis.Text = 'Use analysis settings...'
        $useAnalysis.SetBounds(125, 359, 228, 36)
        $useAnalysis.Enabled = [bool]$Executable
        $clearObservedSetup = {
            $observedSetup.ExecutableDigest = $null
            $useAnalysis.Text = 'Use analysis settings...'
        }
        $provider.add_SelectedIndexChanged($clearObservedSetup)
        $launch.add_SelectedIndexChanged($clearObservedSetup)
        $omitFile.add_CheckedChanged($clearObservedSetup)
        $access.add_SelectedIndexChanged($clearObservedSetup)
        $applyObservedSetup = {
            param($choice, [string] $digest)
            $provider.SelectedIndex = $choice.Provider
            $launch.SelectedIndex = $choice.Launch
            $omitFile.Checked = $choice.OmitFileArgument
            $observedSetup.ExecutableDigest = $digest
            $useAnalysis.Text = "Analysis setup ($($choice.FileExtension))"
        }
        $useAnalysis.Add_Click({
            $picker = [Windows.Forms.OpenFileDialog]::new()
            try {
                if ($access.SelectedIndex -lt 0) { throw 'Choose the requested access first.' }
                $picker.Title = 'Choose the workspace analysis report'
                $picker.Filter = 'Application analysis (*.json)|*.json'
                if ($picker.ShowDialog($scope) -ne 'OK') { return }
                $report = (Read-ApplicationAnalysisReport -Path $picker.FileName -Section 'WorkspaceActivity').Report
                $digest = (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
                $requestedAccess = @('view', 'view-edit')[$access.SelectedIndex]
                $choices = @(Get-AnalyzedApplicationSetups $report $Executable $digest $requestedAccess |
                    Sort-Object FileExtension, Provider, Launch, OmitFileArgument -Unique)
                if (!$choices.Count) { throw 'Analyze a protected run for the requested access and include its file type.' }
                if ($choices.Count -eq 1) {
                    & $applyObservedSetup $choices[0] $digest
                    return
                }
                while ($reviewOptions.Items.Count -gt 0) {
                    $previous = $reviewOptions.Items[0]
                    $reviewOptions.Items.RemoveAt(0)
                    $previous.Dispose()
                }
                foreach ($choice in $choices) {
                    $label = "$($choice.FileExtension) - $($provider.Items[$choice.Provider]) - $($launch.Items[$choice.Launch])"
                    if ($choice.OmitFileArgument) { $label += ' (no file argument)' }
                    $item = [Windows.Forms.ToolStripMenuItem]::new($label)
                    $item.Tag = @{ Choice = $choice; ExecutableDigest = $digest }
                    $item.Add_Click({
                        param($sender, $eventArgs)
                        & $applyObservedSetup $sender.Tag.Choice $sender.Tag.ExecutableDigest
                    })
                    [void] $reviewOptions.Items.Add($item)
                }
                $reviewOptions.Show($useAnalysis, [Drawing.Point]::new(0, $useAnalysis.Height))
            } catch {
                [void] [Windows.Forms.MessageBox]::Show($scope, $_.Exception.Message, 'Mexasafe - Analysis settings', 'OK', 'Warning')
            } finally { $picker.Dispose() }
        })
        $scope.Controls.Add($useAnalysis)
        $prepare = [Windows.Forms.Button]::new()
        $prepare.Text = 'Prepare profile'
        $prepare.SetBounds(372, 359, 172, 36)
        $prepare.DialogResult = 'OK'
        $scope.Controls.Add($prepare)
        if ($scope.ShowDialog() -ne 'OK') { return }
        if ($folder.Text.Trim() -notmatch '\A(?!0{32}\z)[0-9a-fA-F]{32}\z' -or $access.SelectedIndex -lt 0) {
            throw 'Enter the requested folder ID and choose its requested access.'
        }
        $helperSelections = @($helpers.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $successors = @($helperSelections | Where-Object { $_ -like 'successor:*' })
        if ($successors.Count -gt 1) { throw 'Select one launcher successor profile.' }
        if ($successors.Count -eq 1 -and $successors[0] -notmatch '\Asuccessor:(?!0{32}\z)[0-9a-fA-F]{32}\z') {
            throw 'Enter the reviewed successor as successor:ID.'
        }
        $successorId = if ($successors.Count -eq 1) { $successors[0].Substring('successor:'.Length) }
        $helperSelections = @($helperSelections | Where-Object { $_ -notlike 'successor:*' })
        @{
            Folder = $folder.Text.Trim().ToLowerInvariant()
            Access = @('view', 'view-edit')[$access.SelectedIndex]
            Provider = @('', 'winfsp', 'winfsp-local', 'dokany')[$provider.SelectedIndex]
            Companion = $launch.SelectedIndex -in 1, 2, 3, 4
            Contained = $launch.SelectedIndex -in 3, 4, 5
            WorkspaceWorkingDirectory = $launch.SelectedIndex -in 2, 4
            OmitWorkspaceFileArgument = $omitFile.Checked
            ImportComponentReview = $importReview.Checked
            AnalyzedExecutableSha256 = $observedSetup.ExecutableDigest
            WorkspaceAppHelper = [string[]]@($helperSelections | Where-Object { -not $_.Contains('/') })
            WorkspaceLauncherSuccessor = $successorId
            LocalComHelper = [string[]]@($helperSelections | Where-Object { $_.Contains('/') })
        }
    } finally { $reviewOptions.Dispose(); $scope.Dispose() }
}

function Remove-ApplicationReviewStage {
    param([string] $Directory)

    foreach ($name in 'base.tsv', 'candidate.tsv') {
        [IO.File]::Delete((Join-Path $Directory $name))
    }
    [IO.Directory]::Delete($Directory)
}

function Initialize-ApplicationReviewCompanionRuntime {
    param([Microsoft.Win32.RegistryKey] $Key, [string] $ServiceImage, [string] $OwnerSid,
        [string] $ReviewTool)

    $signature = Get-AuthenticodeSignature -LiteralPath $ReviewTool
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) {
        throw 'Applying the first companion profile requires a signed release review tool.'
    }
    $signer = Get-ReleaseCertificateSha256 $signature.SignerCertificate
    $directory = New-InstallDirectory (Join-Path (Get-ProtectedProgramFiles) ('.mexasafe-companion-review-' +
        [guid]::NewGuid().ToString('N'))) 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $tools = 'CompanionAccount.psm1', 'ReleasePayload.psm1'
    try {
        Copy-InstallPayload $PSScriptRoot $directory $tools
        foreach ($name in $tools) {
            Assert-ReleaseSignature (Get-ReleasePayloadFile $directory $name) $signer
        }
        $module = Import-Module (Join-Path $directory 'CompanionAccount.psm1') -Scope Local -PassThru
        try {
            Stop-MexasafeCompanionRuntime $ServiceImage
            Initialize-MexasafeInstalledCompanionAccounts $Key $OwnerSid
            Register-MexasafeCompanionRuntime $ServiceImage $OwnerSid -IfMissing
        } finally { Remove-Module -ModuleInfo $module -ErrorAction SilentlyContinue }
    } finally {
        foreach ($name in $tools) { [IO.File]::Delete((Join-Path $directory $name)) }
        [IO.Directory]::Delete($directory)
    }
}

function Select-ApplicationReviewComponents {
    param([Windows.Forms.Form] $Owner, [string] $Executable, [bool] $Companion)

    $picker = [Windows.Forms.OpenFileDialog]::new()
    try {
        $picker.Title = 'Choose the application analysis report'
        $picker.Filter = 'Application analysis (*.json)|*.json'
        if ($picker.ShowDialog($Owner) -ne 'OK') { return }
        $review = Read-ApplicationAnalysisReport -Path $picker.FileName
    } finally { $picker.Dispose() }
    if ($review.Report.Executable -ine $Executable) {
        throw 'The analysis report describes a different installed executable.'
    }
    $components = @($review.Report.ComponentReview | Where-Object {
        $_.RelativePath -is [string] -and $_.RelativePath -notmatch '\p{C}' -and $_.SuggestedRow -is [string] -and
        (($_.Role -ceq 'loaded-module' -and ($_.Signature -ceq 'Valid' -or ($Companion -and $_.Signature -ceq 'NotSigned'))) -or
        ($Companion -and $_.Role -ceq 'workspace-helper' -and $_.Signature -ceq 'Valid'))
    })
    if ($components.Count -eq 0) { throw 'The report has no selectable dependencies for this launch account.' }

    $selection = [Windows.Forms.Form]::new()
    try {
        $selection.Text = 'Mexasafe - Review app dependencies'
        $selection.Font = $Owner.Font
        $selection.StartPosition = 'CenterParent'
        $selection.AutoScaleDimensions = [Drawing.SizeF]::new(96, 96)
        $selection.AutoScaleMode = 'Dpi'
        $selection.FormBorderStyle = 'FixedDialog'
        $selection.MaximizeBox = $false
        $selection.MinimizeBox = $false
        $selection.ClientSize = [Drawing.Size]::new(760, 390)
        $caption = [Windows.Forms.Label]::new()
        $caption.Text = "Select each dependency to include. The approval preview shows its exact SHA-256.`r`nAnalysis SHA-256: $($review.Digest)"
        $caption.SetBounds(18, 16, 724, 52)
        $selection.Controls.Add($caption)
        $list = [Windows.Forms.CheckedListBox]::new()
        $list.AccessibleName = 'Observed app dependencies'
        $list.CheckOnClick = $true
        $list.HorizontalScrollbar = $true
        $list.SetBounds(18, 72, 724, 250)
        foreach ($component in $components) {
            $kind = if ($component.Signature -ceq 'NotSigned') { 'Unsigned module' }
                elseif ($component.Role -ceq 'workspace-helper') { 'Signed helper' } else { 'Signed module' }
            [void] $list.Items.Add("$kind - $($component.RelativePath)")
        }
        $selection.Controls.Add($list)
        $cancel = [Windows.Forms.Button]::new()
        $cancel.Text = 'Cancel'
        $cancel.SetBounds(18, 336, 95, 36)
        $cancel.DialogResult = 'Cancel'
        $selection.CancelButton = $cancel
        $selection.Controls.Add($cancel)
        $use = [Windows.Forms.Button]::new()
        $use.Text = 'Use selected dependencies'
        $use.SetBounds(509, 336, 233, 36)
        $use.DialogResult = 'OK'
        $selection.Controls.Add($use)
        if ($selection.ShowDialog($Owner) -ne 'OK') { return }
        if ($list.CheckedIndices.Count -eq 0) { throw 'Select at least one dependency from the report.' }
        @{
            AnalysisReportPath = $review.Path
            ReviewedAnalysisSha256 = $review.Digest
            ReviewedComponentPath = [string[]]@($list.CheckedIndices | ForEach-Object { $components[$_].RelativePath })
        }
    } finally { $selection.Dispose() }
}

function New-ApplicationReviewCandidate {
    param([string] $ProfileTool, [string] $Vault, [string] $Ticket, [string] $Folder,
        [string] $Access, [string] $Executable, [string] $Provider,
        [bool] $Companion, [bool] $Contained, [bool] $WorkspaceWorkingDirectory,
        [bool] $OmitWorkspaceFileArgument, [hashtable] $ReviewedComponents,
        [string[]] $WorkspaceAppHelper, [string] $WorkspaceLauncherSuccessor, [string[]] $LocalComHelper)

    foreach ($id in @($Vault, $Ticket, $Folder)) {
        if ($id -notmatch '\A(?!0{32}\z)[0-9a-fA-F]{32}\z') {
            throw 'Enter the vault ID, ticket, and protected folder ID for the request.'
        }
    }
    # Reproduce the profile ID when a confirmed decision needs another publication attempt.
    $reviewIdentity = 'Mexasafe app review profile v1 ' + $Vault.ToLowerInvariant() + ' ' + $Ticket.ToLowerInvariant()
    $profileId = (Get-ApplicationPolicySha256 ([Text.Encoding]::ASCII.GetBytes($reviewIdentity))).Substring(0, 32)
    $programFiles = Get-ProtectedProgramFiles
    $destination = Join-Path $programFiles 'Mexasafe'
    Assert-PublishedReleaseDirectory $destination
    if ((Read-ReleasePayloadManifest $destination).Format -notin 4, 5) {
        throw 'Preparing an app review requires a format 4 or 5 Mexasafe installation.'
    }
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $discovery = $null
    $policyKey = $null
    try {
        $discovery = $machine.OpenSubKey('SOFTWARE\Mexasafe')
        if ($null -eq $discovery) { throw 'The protected Mexasafe installation is missing.' }
        Assert-ProtectedRegistryKey $discovery (Get-DiscoveryRegistryDacl)
        $owner = Read-BrokerIdentityRecord ($discovery.GetValue('BrokerIdentity')) (Join-Path $destination 'vault-service.exe')
        $policyKey = $discovery.OpenSubKey('BrokerPolicy')
        if ($null -eq $policyKey) { throw 'The installed broker policy key is missing.' }
        Assert-ProtectedRegistryKey $policyKey "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;$owner)"
        $base = $policyKey.GetValue('Configuration')
        if ($base -isnot [byte[]] -or $base.Length -eq 0 -or $base.Length -gt 262144) {
            throw 'The installed broker policy is missing or invalid.'
        }
    } finally {
        if ($null -ne $policyKey) { $policyKey.Dispose() }
        if ($null -ne $discovery) { $discovery.Dispose() }
        $machine.Dispose()
    }
    $policy = [Text.UTF8Encoding]::new($false, $true).GetString($base)
    $scopes = [regex]::Matches($policy, "(?m)^(?:folder-migration|first-import)`t[0-9a-f]{32}`t$Vault`t$Folder`t([0-9a-f]{32})`t", 'IgnoreCase')
    if ($scopes.Count -ne 1) { throw 'The installed policy does not identify one exact generation for this folder.' }
    $protectedScope = $Folder + '/' + $scopes[0].Groups[1].Value.ToLowerInvariant()
    $baseDigest = Get-ApplicationPolicySha256 $base
    $directory = New-InstallDirectory (Join-Path $programFiles ('.mexasafe-app-review-' + [guid]::NewGuid().ToString('N'))) `
        'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    try {
        $basePath = Join-Path $directory 'base.tsv'
        [IO.File]::WriteAllBytes($basePath, $base)
        $workspaceParameters = @{
            CompanionWorkspace = $Companion
            WorkspaceWorkingDirectory = $WorkspaceWorkingDirectory
            OmitWorkspaceFileArgument = $OmitWorkspaceFileArgument
        }
        if ($Contained) {
            if ($Companion) { $workspaceParameters.CompanionIsolation = 'contained' }
            else { $workspaceParameters.SignedInContained = $true }
        }
        if ($Provider) { $workspaceParameters.WorkspaceProvider = $Provider }
        if ($WorkspaceAppHelper) { $workspaceParameters.WorkspaceAppHelper = $WorkspaceAppHelper }
        if ($WorkspaceLauncherSuccessor) { $workspaceParameters.WorkspaceLauncherSuccessor = $WorkspaceLauncherSuccessor }
        if ($LocalComHelper) { $workspaceParameters.LocalComHelper = $LocalComHelper }
        if ($ReviewedComponents) {
            $workspaceParameters += $ReviewedComponents
        }
        $candidate = & $ProfileTool -ProfileId $profileId -ApplicationPath $Executable `
            -Label ([IO.Path]::GetFileNameWithoutExtension($Executable)) -VaultId $Vault -ProtectedFolderScope $protectedScope `
            -Access $Access -BasePolicyPath $basePath -BasePolicySha256 $baseDigest -OutputPolicyPath (Join-Path $directory 'candidate.tsv') @workspaceParameters
        [pscustomobject]@{ Directory = $directory; Profile = $candidate; BaseDigest = $baseDigest }
    } catch {
        Remove-ApplicationReviewStage $directory
        throw
    }
}

function Show-ApplicationReviewWindow {
    param([string] $ProfileTool)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $dialog = [Windows.Forms.Form]::new()
    $font = [Drawing.Font]::new('Segoe UI', 10)
    $stages = [Collections.Generic.List[string]]::new()
    try {
        $dialog.Text = 'Mexasafe - Administrator app review'
        $dialog.Font = $font
        $dialog.StartPosition = 'CenterScreen'
        $dialog.AutoScaleDimensions = [Drawing.SizeF]::new(96, 96)
        $dialog.AutoScaleMode = 'Dpi'
        $dialog.FormBorderStyle = 'FixedDialog'
        $dialog.MaximizeBox = $false
        $dialog.MinimizeBox = $false
        $dialog.ClientSize = [Drawing.Size]::new(780, 411)

        $intro = [Windows.Forms.Label]::new()
        $intro.Text = 'Paste the request IDs, then prepare an installed app or load an already reviewed policy. Approval and decline require the Mexasafe service to be stopped.'
        $intro.SetBounds(20, 15, 740, 55)
        $dialog.Controls.Add($intro)
        $inputs = @{}
        $fields = [ordered] @{
            ReviewVaultId = 'Vault ID'
            ReviewTicket = 'Request ticket'
            ProfileId = 'Reviewed profile ID'
            CandidatePolicyPath = 'Reviewed policy file'
            CandidatePolicySha256 = 'Reviewed policy SHA-256'
            ExpectedInstalledPolicySha256 = 'Installed policy SHA-256'
            ReviewedInstallerSha256 = 'Reviewed MSI SHA-256 (if used)'
        }
        $top = 73
        foreach ($field in $fields.GetEnumerator()) {
            $label = [Windows.Forms.Label]::new()
            $label.Text = $field.Value
            $label.SetBounds(20, $top + 3, 234, 27)
            $dialog.Controls.Add($label)
            $input = [Windows.Forms.TextBox]::new()
            $input.AccessibleName = $field.Value
            $input.MaxLength = if ($field.Key -eq 'CandidatePolicyPath') { 32767 } else { 64 }
            $width = if ($field.Key -in 'CandidatePolicyPath', 'ReviewedInstallerSha256') { 400 } else { 500 }
            $input.SetBounds(260, $top, $width, 28)
            $dialog.Controls.Add($input)
            $inputs[$field.Key] = $input
            $top += 38
        }

        $browse = [Windows.Forms.Button]::new()
        $browse.Text = 'Browse...'
        $browse.SetBounds(674, 184, 86, 30)
        $browse.Add_Click({
            $picker = [Windows.Forms.OpenFileDialog]::new()
            try {
                $picker.Title = 'Choose the reviewed app policy'
                $picker.Filter = 'Broker policy (*.tsv)|*.tsv|All files (*.*)|*.*'
                if ($picker.ShowDialog($dialog) -eq 'OK') {
                    $inputs.CandidatePolicyPath.Text = $picker.FileName
                }
            } finally { $picker.Dispose() }
        })
        $dialog.Controls.Add($browse)

        $reviewHints = @{ Vault = ''; Ticket = ''; Folder = ''; Access = ''; Material = ''; Digest = '' }
        $msi = [Windows.Forms.Button]::new()
        $msi.Text = 'Select MSI...'
        $msi.SetBounds(674, 298, 86, 30)
        $msi.Add_Click({
            $picker = [Windows.Forms.OpenFileDialog]::new()
            try {
                $picker.Title = 'Select the independently reviewed MSI'
                $picker.Filter = 'Windows Installer (*.msi)|*.msi'
                if ($picker.ShowDialog($dialog) -ne 'OK') { return }
                $file = Get-Item -LiteralPath $picker.FileName -Force
                if ($file -isnot [IO.FileInfo] -or $file.Extension -ine '.msi' -or
                    ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw 'Select the reviewed MSI file from its trusted source.'
                }
                $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
                try { $digest = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
                finally { $stream.Dispose() }
                if ($reviewHints.Vault -ieq $inputs.ReviewVaultId.Text.Trim() -and
                    $reviewHints.Ticket -ieq $inputs.ReviewTicket.Text.Trim() -and
                    $reviewHints.Material -and ($reviewHints.Material -cne 'Installer' -or
                    ($reviewHints.Digest -and $digest -ine $reviewHints.Digest))) {
                    throw 'This MSI does not match the pasted request.'
                }
                $inputs.ReviewedInstallerSha256.Text = $digest
            } catch {
                [void] [Windows.Forms.MessageBox]::Show($dialog, $_.Exception.Message, 'Mexasafe - MSI review incomplete', 'OK', 'Warning')
            } finally { $picker.Dispose() }
        })
        $dialog.Controls.Add($msi)

        $prepare = [Windows.Forms.Button]::new()
        $prepare.Text = 'Prepare app...'
        $prepare.SetBounds(124, 351, 126, 36)
        $prepare.Add_Click({
            try {
                $useHints = $reviewHints.Vault -ieq $inputs.ReviewVaultId.Text.Trim() -and
                    $reviewHints.Ticket -ieq $inputs.ReviewTicket.Text.Trim()
                $picker = [Windows.Forms.OpenFileDialog]::new()
                try {
                    $picker.Title = 'Choose the installed application executable'
                    $picker.Filter = 'Windows application (*.exe)|*.exe'
                    if ($picker.ShowDialog($dialog) -ne 'OK') { return }
                    $target = Select-ApplicationReviewScope -Font $font -Executable $picker.FileName `
                        -FolderHint $(if ($useHints) { $reviewHints.Folder }) `
                        -AccessHint $(if ($useHints) { $reviewHints.Access })
                    if ($null -eq $target) { return }
                    $reviewedComponents = $null
                    if ($target.ImportComponentReview) {
                        $reviewedComponents = Select-ApplicationReviewComponents -Owner $dialog `
                            -Executable $picker.FileName -Companion $target.Companion
                        if ($null -eq $reviewedComponents) { return }
                    }
                    $candidate = New-ApplicationReviewCandidate -ProfileTool $ProfileTool -Vault $inputs.ReviewVaultId.Text.Trim() `
                        -Ticket $inputs.ReviewTicket.Text.Trim() `
                        -Folder $target.Folder -Access $target.Access -Executable $picker.FileName -Provider $target.Provider `
                        -Companion $target.Companion -Contained $target.Contained -WorkspaceWorkingDirectory $target.WorkspaceWorkingDirectory `
                        -OmitWorkspaceFileArgument $target.OmitWorkspaceFileArgument `
                        -ReviewedComponents $reviewedComponents -WorkspaceAppHelper $target.WorkspaceAppHelper `
                        -WorkspaceLauncherSuccessor $target.WorkspaceLauncherSuccessor `
                        -LocalComHelper $target.LocalComHelper
                    $stages.Add($candidate.Directory)
                    if ($target.AnalyzedExecutableSha256 -and
                        $candidate.Profile.ApplicationSha256 -ine $target.AnalyzedExecutableSha256) {
                        throw 'The executable changed after the analysis settings were selected.'
                    }
                    if ($useHints -and $reviewHints.Material -ceq 'Executable' -and $reviewHints.Digest -and
                        $candidate.Profile.ApplicationSha256 -ine $reviewHints.Digest) {
                        throw 'This executable does not match the pasted request.'
                    }
                    $inputs.ProfileId.Text = $candidate.Profile.ProfileId
                    $inputs.CandidatePolicyPath.Text = $candidate.Profile.CandidatePolicyPath
                    $inputs.CandidatePolicySha256.Text = $candidate.Profile.CandidatePolicySha256
                    $inputs.ExpectedInstalledPolicySha256.Text = $candidate.BaseDigest
                } finally { $picker.Dispose() }
            } catch {
                [void] [Windows.Forms.MessageBox]::Show($dialog, $_.Exception.Message, 'Mexasafe - Profile preparation incomplete', 'OK', 'Warning')
            }
        })
        $dialog.Controls.Add($prepare)

        $paste = [Windows.Forms.Button]::new()
        $paste.Text = 'Paste request IDs'
        $paste.SetBounds(260, 351, 153, 36)
        $paste.Add_Click({
            try {
                $details = [Windows.Forms.Clipboard]::GetText()
                $vaults = [regex]::Matches($details, '(?im)^Vault ID:[ \t]*([0-9a-f]{32})[ \t]*\r?$')
                $tickets = [regex]::Matches($details, '(?im)^Ticket:[ \t]*([0-9a-f]{32})[ \t]*\r?$')
                if ($vaults.Count -ne 1 -or $tickets.Count -ne 1) {
                    throw 'Copy details for one request, or enter its vault ID and ticket in the two fields.'
                }
                $vault = $vaults[0].Groups[1].Value
                $ticket = $tickets[0].Groups[1].Value
                if ($inputs.ReviewVaultId.Text.Trim() -ine $vault -or $inputs.ReviewTicket.Text.Trim() -ine $ticket) {
                    foreach ($field in 'ProfileId', 'CandidatePolicyPath', 'CandidatePolicySha256',
                            'ExpectedInstalledPolicySha256', 'ReviewedInstallerSha256') {
                        $inputs[$field].Clear()
                    }
                }
                $inputs.ReviewVaultId.Text = $vault
                $inputs.ReviewTicket.Text = $ticket
                $reviewHints.Vault = $vault
                $reviewHints.Ticket = $ticket
                $folder = [regex]::Match($details, '(?im)^Folder ID:[ \t]*([0-9a-f]{32})[ \t]*\r?$')
                $access = [regex]::Match($details, '(?m)^Access:[ \t]*(View only|View and edit)[ \t]*\r?$')
                $reviewHints.Folder = $folder.Groups[1].Value
                $reviewHints.Access = $access.Groups[1].Value
                $reviewHints.Material = [regex]::Match($details, '(?m)^Material:[ \t]*(Executable|Installer)[ \t]*\r?$').Groups[1].Value
                $reviewHints.Digest = [regex]::Match($details, '(?im)^SHA-256:[ \t]*([0-9a-f]{64})[ \t]*\r?$').Groups[1].Value
            } catch {
                [void] [Windows.Forms.MessageBox]::Show($dialog, $_.Exception.Message, 'Mexasafe - Paste request IDs', 'OK', 'Warning')
            }
        })
        $dialog.Controls.Add($paste)

        foreach ($action in @(
            @{ Text = 'Cancel'; Left = 20; Result = 'Cancel'; Width = 95 }
            @{ Text = 'Decline request...'; Left = 430; Result = 'No'; Width = 145 }
            @{ Text = 'Review for approval...'; Left = 585; Result = 'Yes'; Width = 175 }
        )) {
            $button = [Windows.Forms.Button]::new()
            $button.Text = $action.Text
            $button.SetBounds($action.Left, 351, $action.Width, 36)
            $button.DialogResult = $action.Result
            $dialog.Controls.Add($button)
            if ($action.Result -eq 'Cancel') { $dialog.CancelButton = $button }
        }

        while ($true) {
            $decision = $dialog.ShowDialog()
            if ($decision -notin 'Yes', 'No') { return }
            try {
                $arguments = @{
                    ReviewVaultId = $inputs.ReviewVaultId.Text.Trim()
                    ReviewTicket = $inputs.ReviewTicket.Text.Trim()
                }
                foreach ($field in 'ReviewVaultId', 'ReviewTicket') {
                    if ($arguments[$field] -notmatch '\A(?!0{32}\z)[0-9a-fA-F]{32}\z') {
                        throw 'Enter a valid vault ID and request ticket.'
                    }
                }
                $scope = "Vault ID: $($arguments.ReviewVaultId)`r`nTicket: $($arguments.ReviewTicket)"
                if ($decision -eq 'Yes') {
                    foreach ($field in 'ProfileId', 'CandidatePolicyPath', 'CandidatePolicySha256',
                            'ExpectedInstalledPolicySha256', 'ReviewedInstallerSha256') {
                        $arguments[$field] = $inputs[$field].Text.Trim()
                    }
                    $useHints = $reviewHints.Vault -ieq $arguments.ReviewVaultId -and
                        $reviewHints.Ticket -ieq $arguments.ReviewTicket
                    if ($useHints -and $reviewHints.Material -ceq 'Installer' -and
                        $reviewHints.Digest -and $arguments.ReviewedInstallerSha256 -ine $reviewHints.Digest) {
                        throw 'Select the MSI that matches the pasted request, or enter its independently reviewed SHA-256.'
                    }
                    if (!$arguments.ReviewedInstallerSha256) {
                        $arguments.Remove('ReviewedInstallerSha256')
                    } elseif ($arguments.ReviewedInstallerSha256 -notmatch '\A(?!0{64}\z)[0-9a-fA-F]{64}\z') {
                        throw 'Enter the independently reviewed MSI SHA-256, or leave it empty for an executable request.'
                    }
                    if ($arguments.ProfileId -notmatch '\A(?!0{32}\z)[0-9a-fA-F]{32}\z' -or
                        $arguments.CandidatePolicySha256 -notmatch '\A(?!0{64}\z)[0-9a-fA-F]{64}\z' -or
                        $arguments.ExpectedInstalledPolicySha256 -notmatch '\A(?!0{64}\z)[0-9a-fA-F]{64}\z') {
                        throw 'Enter a valid profile ID, reviewed policy SHA-256, and installed policy SHA-256.'
                    }
                    $record = Read-InstallPolicy $arguments.CandidatePolicyPath $arguments.CandidatePolicySha256
                    $text = [Text.UTF8Encoding]::new($false, $true).GetString($record)
                    $profile = [regex]::Escape($arguments.ProfileId)
                    $rows = @($text -split '\r?\n' | Where-Object { $_ -match "\Adocument-profile(?:-[a-z-]+)?\t$profile\t" })
                    if ($rows.Count -eq 0) { throw 'The reviewed policy does not contain the selected profile.' }
                    if (-not (Confirm-ReviewedApplicationProfile -Scope $scope -Rows $rows -Font $font `
                            -InstallerDigest ($arguments['ReviewedInstallerSha256']))) { continue }
                    $arguments.Apply = $true
                } else {
                    $confirmation = "Decline this app request?`r`n`r`n$scope"
                    if ([Windows.Forms.MessageBox]::Show($confirmation, 'Mexasafe - Confirm decision',
                            'OKCancel', 'Question', 'Button2') -ne 'OK') { continue }
                    $arguments.DeclineReview = $true
                }

                $result = & $ProfileTool @arguments
                $message = if ($decision -eq 'No') { 'Request declined.' } else {
                    'Policy applied. Start Mexasafe normally and refresh the request to confirm publication.'
                }
                [void] [Windows.Forms.MessageBox]::Show($message, 'Mexasafe')
                return $result
            } catch {
                [void] [Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Mexasafe - Review incomplete', 'OK', 'Warning')
            }
        }
    } finally {
        foreach ($stage in $stages) {
            try { Remove-ApplicationReviewStage $stage }
            catch { Write-Warning 'Could not remove a private temporary app review directory.' }
        }
        $dialog.Dispose()
        $font.Dispose()
    }
}

if ($PSCmdlet.ParameterSetName -eq 'ReviewWindow') {
    if (!$ReviewWindow -or -not [Environment]::UserInteractive) { throw 'Use -ReviewWindow from an interactive Windows desktop.' }
    Show-ApplicationReviewWindow -ProfileTool $PSCommandPath
    return
}

if ([bool] $Apply -ne ($PSBoundParameters.ContainsKey('ExpectedInstalledPolicySha256'))) {
    throw 'Supply -Apply and -ExpectedInstalledPolicySha256 together.'
}
if ($PSCmdlet.ParameterSetName -eq 'Candidate' -and ($ReviewVaultId -or $ReviewTicket -or $ReviewedInstallerSha256)) {
    if (-not $Apply -or -not $ReviewVaultId -or -not $ReviewTicket) {
        throw 'Publishing an app review requires -Apply, -ReviewVaultId, and -ReviewTicket.'
    }
}

$null = Get-NativeReleaseArchitecture
if ($PSCmdlet.ParameterSetName -eq 'Trace') {
    if ($TraceAction -eq 'Stop' -and ($PSBoundParameters.ContainsKey('TraceMaximumMiB') -or $TraceFileActivityOnly -or $TraceChildProcessMitigations)) {
        throw 'Set trace size and providers when starting the capture.'
    }
    Set-ApplicationAnalysisTrace -Action $TraceAction -RunId $TraceRunId -Path $AnalysisTracePath `
        -MaximumMiB $TraceMaximumMiB -FileActivityOnly ([bool]$TraceFileActivityOnly) `
        -ChildProcessMitigations ([bool]$TraceChildProcessMitigations)
    return
}
if ($PSCmdlet.ParameterSetName -eq 'Analyze') {
    if ($ComLaunchSid -and !$ComProgId -and !$ComClassId) {
        throw 'COM launch permission review requires an explicit ProgID or CLSID.'
    }
    if ($RequireWorkflowAccess) {
        if (!$ProfileId -or !$FileExtension -or !$ExpectedWorkspaceProvider -or !$ExpectedLaunchContext -or !$ExpectedLaunchForm) {
            throw 'Workflow qualification requires an observed profile, requested file types, and the expected provider and launch setup.'
        }
        if (($ExpectedLaunchForm -ceq 'custom') -ne [bool]$ExpectedProfileRevision) {
            throw '-ExpectedProfileRevision is required exactly when -ExpectedLaunchForm is custom.'
        }
    } elseif ($ExpectedWorkspaceProvider -or $ExpectedLaunchContext -or $ExpectedLaunchForm -or $ExpectedProfileRevision) {
        throw 'Expected workspace settings require -RequireWorkflowAccess.'
    }
    $analysis = Get-ApplicationAnalysis -Path $ApplicationPath -Extensions $FileExtension
    if ($ComProgId -or $ComClassId) {
        $requested = @($ComProgId | Sort-Object -Unique)
        $requestedClasses = @($ComClassId | Sort-Object -Unique)
        $launchSid = if ($ComLaunchSid) { [Security.Principal.SecurityIdentifier]::new($ComLaunchSid) }
        $analysis.RequestedComClasses = Get-MachineAppComRegistrations -ProgIds $requested -LaunchSid $launchSid `
            -ClassIds $requestedClasses
        $analysis.RequestedComClasses.RequestedProgIds = $requested
        if ($requestedClasses.Count) {
            $analysis.RequestedComClasses.RequestedClassIds = @($requestedClasses | ForEach-Object { $_.ToString('B') })
        }
    }
    if ($WorkspaceTraceDocument -and (!$AnalysisTracePath -or !$WorkspaceTraceRoot)) {
        throw '-WorkspaceTraceDocument requires a stopped trace and at least one trace root.'
    }
    if ($TraceExternalExecutable -and !$AnalysisTracePath) { throw '-TraceExternalExecutable requires a stopped analysis trace.' }
    if (($ControlTraceRoot -or $ControlTraceDocument) -and
        (!$ControlTraceRoot -or !$ControlTraceDocument -or !$WorkspaceTraceDocument -or !$ProfileId -or $StartupProcessId)) {
        throw 'A same-session comparison requires a protected profile and document, and both ordinary control options.'
    }
    if ($ProfileId -or $StartupProcessId -or $AnalysisStart -ne [DateTime]::MinValue -or $AnalysisEnd -ne [DateTime]::MinValue -or $AnalysisTracePath -or $WorkspaceTraceRoot) {
        if ($AnalysisStart.Kind -eq [DateTimeKind]::Utc) { $AnalysisStart = $AnalysisStart.ToLocalTime() }
        if ($AnalysisEnd.Kind -eq [DateTimeKind]::Utc) { $AnalysisEnd = $AnalysisEnd.ToLocalTime() }
        if ($AnalysisStart -eq [DateTime]::MinValue -or $AnalysisEnd -le $AnalysisStart) {
            throw 'Dynamic analysis requires an ordered capture start and end time.'
        }
        $sessions = @()
        $startedHelpers = @()
        $enrolledProcesses = @()
        if ($StartupProcessId) {
            if ($ProfileId -or ($WorkspaceTraceRoot -and !$WorkspaceTraceDocument) -or -not $AnalysisTracePath) {
                throw 'Startup analysis requires a stopped capture and a startup PID. Supply both the trace root and selected document for an ordinary-storage comparison.'
            }
        } else {
            if (-not $ProfileId) { throw 'Workspace analysis requires the observed profile ID.' }
            $observedExtensions = if ($FileExtension) { $FileExtension } else {
                @($analysis.RegisteredOpens | ForEach-Object { $_.Extension })
            }
            $analysis.WorkspaceActivity = Get-WorkspaceActivityAnalysis -Profile $ProfileId -Start $AnalysisStart -End $AnalysisEnd `
                -ExecutableSha256 $analysis.Sha256 -FileExtension $observedExtensions
            $sessions = $analysis.WorkspaceActivity.Sessions
            $startedHelpers = $analysis.WorkspaceActivity.StartedHelpers
            $enrolledProcesses = $analysis.WorkspaceActivity.EnrolledProcesses
        }
        if ($AnalysisTracePath) {
            $installationDirectory = [IO.Path]::GetDirectoryName($analysis.Executable)
            $externalExecutableIndex = if ($TraceExternalExecutable) {
                Get-ExternalTraceExecutableIndex -Paths $TraceExternalExecutable -ApplicationDirectory $installationDirectory
            }
            $analysis.TraceActivity = Get-ApplicationTraceAnalysis -Path $AnalysisTracePath -Start $AnalysisStart -End $AnalysisEnd `
                -Sessions $sessions -StartedHelpers $startedHelpers -EnrolledProcesses $enrolledProcesses `
                -Roots $WorkspaceTraceRoot -DocumentPaths $WorkspaceTraceDocument `
                -ControlRoots $ControlTraceRoot -ControlPaths $ControlTraceDocument `
                -InstallationDirectory $installationDirectory -Components $analysis.Files.Components `
                -StartupPid $StartupProcessId -StartupImage ([IO.Path]::GetFileName($analysis.Executable)) `
                -ExternalExecutableIndex $externalExecutableIndex
            $observedClasses = @($analysis.TraceActivity.ObservedComClassLookups |
                ForEach-Object { [Guid]$_.ClassId } | Sort-Object -Unique)
            if ($observedClasses.Count) {
                $resolvedClasses = @($observedClasses | Select-Object -First 16)
                $analysis.ObservedComClasses = Get-MachineAppComRegistrations -ClassIds $resolvedClasses
                $analysis.ObservedComClasses.RegistryScope = 'LocalMachine'
                $analysis.ObservedComClasses.LookupOmittedClassCount = $observedClasses.Count - $resolvedClasses.Count
                $analysis.ObservedComClasses.HelperReview = @(Get-ObservedComHelperReview -ClassIds $resolvedClasses `
                    -Inventory $analysis.ObservedComClasses)
            }
            $analysis.ComponentReview = @(Get-AppComponentReview -Directory $installationDirectory `
                -Observed $analysis.TraceActivity.ObservedComponents `
                -ProtectedInstallation ([bool]($analysis.InstallationProtected -and $analysis.PublisherSha256)))
        }
    }
    if ($RequireWorkflowAccess) {
        $analysis.Qualification = Get-WorkspaceQualification -Activity $analysis.WorkspaceActivity -Build $analysis.Sha256 `
            -FileExtensions $FileExtension -Access $RequireWorkflowAccess -Provider $ExpectedWorkspaceProvider `
            -Context $ExpectedLaunchContext -Form $ExpectedLaunchForm -ProfileRevision $ExpectedProfileRevision `
            -TraceActivity $analysis['TraceActivity']
    }
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $json = $utf8.GetBytes(($analysis | ConvertTo-Json -Depth 12) + "`r`n")
    $reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AnalysisReportPath)
    $report = [IO.File]::Open($reportPath, 'CreateNew', 'Write', 'None')
    try { $report.Write($json, 0, $json.Length) } finally { $report.Dispose() }
    if ($RequireWorkflowAccess -and !$analysis.Qualification.Passed) {
        $failed = $analysis.Qualification.Workflows | Where-Object Result -cne 'Qualified' |
            ForEach-Object { "$($_.FileExtension) $($_.Result)" }
        throw "Protected workflow qualification failed for $($failed -join ', '). Report saved to $reportPath."
    }
    return
}
$destination = Join-Path (Get-ProtectedProgramFiles) 'Mexasafe'
$serviceImage = Join-Path $destination 'vault-service.exe'

if ($PSCmdlet.ParameterSetName -eq 'Prepare') {
    if ($HashOnly -and $PermitSignedUpdates) {
        throw 'Signed updates require a reviewed Authenticode publisher.'
    }
    if ($RegisteredOpenProgId -and $Endpoint -cne 'broker-named-workspace-v1') {
        throw 'A registered file Open command requires a named workspace endpoint.'
    }
    if ($WorkspaceProvider -and $Endpoint -cne 'broker-named-workspace-v1') {
        throw 'A workspace provider requires a named workspace endpoint.'
    }
    if ($CompanionWorkspace -and ($Endpoint -cne 'broker-named-workspace-v1' -or $WorkspaceProvider -ceq 'winfsp')) {
        throw 'A companion profile requires a local named workspace.'
    }
    if ($CompanionIsolation -and -not $CompanionWorkspace) {
        throw '-CompanionIsolation requires -CompanionWorkspace.'
    }
    if ($SignedInContained -and ($CompanionWorkspace -or $WorkspaceProvider -cnotin @('winfsp-local', 'dokany'))) {
        throw '-SignedInContained requires -WorkspaceProvider winfsp-local or dokany and cannot be combined with -CompanionWorkspace.'
    }
    if ($WorkspaceDesktopHooks -and -not $SignedInContained) {
        throw '-WorkspaceDesktopHooks requires -SignedInContained with a local named workspace.'
    }
    if ($WorkspaceWorkingDirectory -and (-not $CompanionWorkspace -or $WorkspaceProvider -cne 'dokany' -or
        -not $ProtectedFolderScope -or $ResourceId)) {
        throw 'The workspace working directory requires -CompanionWorkspace, -WorkspaceProvider dokany, and protected folder scope.'
    }
    if ($OmitWorkspaceFileArgument -and (-not $WorkspaceWorkingDirectory -or $RegisteredOpenProgId)) {
        throw '-OmitWorkspaceFileArgument requires -WorkspaceWorkingDirectory and cannot be combined with -RegisteredOpenProgId.'
    }
    if ($LocalComHelper -and (-not $CompanionWorkspace -or -not $ProtectedFolderScope -or $WorkspaceWorkingDirectory)) {
        throw 'Local COM helper startup requires a companion profile for a protected folder with the default working directory.'
    }
    if ($WorkspaceAppHelper -and (-not $CompanionWorkspace -or -not $ProtectedFolderScope)) {
        throw 'On-demand workspace helpers require a companion profile for a protected folder.'
    }
    if ($WorkspaceLauncherSuccessor -and (-not $CompanionWorkspace -or -not $ProtectedFolderScope -or $ResourceId)) {
        throw 'A launcher successor requires a companion profile scoped to protected folders.'
    }
    if (($AnalysisReportPath -or $ReviewedAnalysisSha256 -or $ReviewedComponentPath) -and
        (-not $AnalysisReportPath -or -not $ReviewedAnalysisSha256 -or -not $ReviewedComponentPath -or $HashOnly)) {
        throw 'Importing reviewed components requires a signed app, analysis report, reviewed SHA-256, and explicit component selections.'
    }
    if ($HashOnly -and $Endpoint -ceq 'broker-named-workspace-v1') {
        throw 'Hash-only approval requires a driverless broker endpoint.'
    }
    if (($Endpoint -ceq 'broker-read-handle-v1' -and $Access -cne 'view') -or
        ($Endpoint -ceq 'broker-read-handle-write-back-v1' -and $Access -cne 'view-edit')) {
        throw 'The protected endpoint does not support the selected access mode.'
    }
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $labelBytes = $utf8.GetByteCount($Label)
    if ($Label.Trim() -cne $Label -or $Label -match '[\p{Cc}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]' -or
        $labelBytes -lt 1 -or $labelBytes -gt 255) {
        throw 'Use a display label of 1 to 255 UTF-8 bytes without control characters.'
    }
    $base = Read-InstallPolicy $BasePolicyPath $BasePolicySha256
    Assert-InstallPolicyImages $base $destination 4
    $policy = $utf8.GetString($base)
    if ($policy -cnotmatch '\AMexasafeBrokerPolicy\t1\r?\n') { throw 'Use a vault broker policy as the base.' }
    $profile = $ProfileId.ToLowerInvariant()
    $vault = $VaultId.ToLowerInvariant()
    if ($policy -inotmatch ('(?m)^vault\t' + $vault + '\t')) {
        throw 'The selected vault is missing from the base policy.'
    }
    if ($policy -imatch ('(?m)^document-profile\t' + $profile + '\t')) {
        throw 'Use a new profile ID or edit the existing profile in a separately reviewed policy.'
    }
    $scopeRows = @(Get-ApplicationProfileScopeRows -Policy $policy -Profile $profile -Vault $vault `
        -Resources $ResourceId -Folders $ProtectedFolderScope -HashOnly:$HashOnly)

    $app = Get-Item -LiteralPath $ApplicationPath -Force
    if ($app -isnot [System.IO.FileInfo] -or $app.Extension -ine '.exe' -or
        ($app.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'Select the exact installed application executable.'
    }
    Assert-ProtectedReleaseDirectory $app.Directory
    $templateRows = @()
    if ($PolicyTemplatePath) {
        $templateRows = @(Get-ApplicationTemplateRows -Path $PolicyTemplatePath -Profile $profile)
    }
    if ($Endpoint -cne 'broker-named-workspace-v1' -and
        @($templateRows -clike "document-profile-transfer-limit`t$profile`t*").Count) {
        throw 'A transfer limit template requires the named workspace endpoint.'
    }
    $templateIsolation = @($templateRows -clike "document-profile-isolation`t$profile`t*")
    if ($templateIsolation.Count -gt 1) { throw 'The selected template declares more than one isolation level.' }
    $requestedIsolation = if ($SignedInContained) { 'contained' } else { $CompanionIsolation }
    if ($requestedIsolation -and $templateIsolation.Count -gt 0 -and
        $templateIsolation -cnotcontains "document-profile-isolation`t$profile`t$requestedIsolation") {
        throw 'The selected template uses a different isolation level.'
    }
    $isolation = if ($requestedIsolation -ceq 'contained' -or
        $templateIsolation -ccontains "document-profile-isolation`t$profile`tcontained") { 'contained' } else { 'strict' }
    $openRows = @()
    if ($RegisteredOpenProgId) {
        $leading = @($templateRows | Where-Object { $_ -clike "document-profile-arg`t*" }).Count
        $openRows = @(ConvertTo-ApplicationOpenRows -Command (Get-MachineOpenCommand -ProgId $RegisteredOpenProgId) `
            -Executable $app.FullName -Profile $profile -LeadingArguments $leading)
    }
    $image = [System.IO.File]::Open($app.FullName, 'Open', 'Read', 'Read')
    $updateRow = $null
    try {
        $publisher = 'hash-only'
        if (-not $HashOnly) {
            $signature = Get-AuthenticodeSignature -LiteralPath $app.FullName
            if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
                throw 'The selected executable requires a trusted Authenticode signature.'
            }
            $publisher = (Get-ReleaseCertificateSha256 $signature.SignerCertificate).ToLowerInvariant()
            if ($PermitSignedUpdates) {
                $metadata = $app.VersionInfo
                $version = '{0}.{1}.{2}.{3}' -f $metadata.FileMajorPart, $metadata.FileMinorPart, $metadata.FileBuildPart, $metadata.FilePrivatePart
                $product = $metadata.ProductName
                if ([string]::IsNullOrWhiteSpace($product) -or $product.Trim() -cne $product -or
                    $product -match '[\p{Cc}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]' -or
                    $utf8.GetByteCount($product) -gt 255 -or $version -ceq '0.0.0.0') {
                    throw 'A signed update profile requires a valid product name and four-part file version.'
                }
                $updateRow = "document-profile-signed-update`t$profile`t$product`t$version`t$($app.DirectoryName)"
            }
        }
        $digest = ((Get-FileHash -InputStream $image -Algorithm SHA256).Hash).ToLowerInvariant()
    } finally {
        $image.Dispose()
    }
    $rows = @("document-profile`t$profile`t$Label`t$($app.FullName)`t$digest`t$publisher`t$Access`t$Endpoint")
    if ($updateRow) { $rows += $updateRow }
    if ($WorkspaceProvider) { $rows += "document-profile-workspace-provider`t$profile`t$WorkspaceProvider" }
    if ($CompanionWorkspace) { $rows += "document-profile-identity`t$profile`tcompanion" }
    if ($requestedIsolation -and $templateIsolation.Count -eq 0) {
        $rows += "document-profile-isolation`t$profile`t$requestedIsolation"
    }
    if ($SignedInContained) { $rows += "document-profile-network`t$profile`tsigned-in-access" }
    if ($WorkspaceDesktopHooks) { $rows += "document-profile-workspace-desktop-hooks`t$profile`tallow" }
    if ($WorkspaceWorkingDirectory) { $rows += "document-profile-working-directory`t$profile`tworkspace" }
    if ($OmitWorkspaceFileArgument) { $rows += "document-profile-file-argument`t$profile`tomit" }
    if ($WorkspaceAppHelper -or $LocalComHelper -or $WorkspaceLauncherSuccessor) {
        $rows += @(Get-WorkspaceAppHelperRows -Policy $policy -Profile $profile -Access $Access -Isolation $isolation `
            -ScopeRows $scopeRows -OnDemand $WorkspaceAppHelper -LocalCom $LocalComHelper `
            -Successor $WorkspaceLauncherSuccessor -Provider $WorkspaceProvider)
    }
    if ($ReviewedComponentPath) {
        $rows += @(Get-ReviewedAppComponentRows -Path $AnalysisReportPath -ReportDigest $ReviewedAnalysisSha256 `
            -Selections $ReviewedComponentPath -Application $app -ApplicationDigest $digest -Publisher $publisher `
            -Profile $profile -UseCompanion ([bool]$CompanionWorkspace) -UseProtectedFolder ([bool]$ProtectedFolderScope))
    }
    $rows += $templateRows
    $rows += $openRows
    $rows += $scopeRows
    $record = $utf8.GetBytes(($policy.TrimEnd([char[]] "`r`n") + "`r`n" + ($rows -join "`r`n") + "`r`n"))
    if ($record.Length -gt 262144) { throw 'The candidate policy exceeds 256 KiB.' }
    $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPolicyPath)
    $output = [System.IO.File]::Open($outputPath, 'CreateNew', 'Write', 'None')
    try {
        $output.Write($record, 0, $record.Length)
        $output.Flush($true)
    } finally {
        $output.Dispose()
    }
    [pscustomobject] @{
        ProfileId = $profile
        Result = 'ApplicationProfileCandidatePrepared'
        CandidatePolicyPath = $outputPath
        CandidatePolicySha256 = (Get-ApplicationPolicySha256 $record)
        ApplicationSha256 = $digest
        PublisherSha256 = if (-not $HashOnly) { $publisher }
    }
    return
}

$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$machine = $null
$key = $null
$policyKey = $null
$stagedCandidate = $false

try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) { throw 'Another Mexasafe maintenance operation is active.' }

    Assert-PublishedReleaseDirectory $destination
    $format = (Read-ReleasePayloadManifest $destination).Format
    if ($format -notin 4, 5) {
        throw 'Application profile verification requires a format 4 or 5 Mexasafe installation.'
    }
    $null = Get-ReleasePayloadFile $destination 'vault-service.exe'
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.OpenSubKey('SOFTWARE\Mexasafe')
    if ($null -eq $key) { throw 'The protected Mexasafe installation is missing.' }
    Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
    $owner = Read-BrokerIdentityRecord ($key.GetValue('BrokerIdentity')) $serviceImage
    Assert-NoPendingWorkspaceRepair $key
    Assert-NoPendingRestorePolicy $key
    Assert-ReleaseStateAllowsMaintenance $key

    $maintenance = @{
        Machine = $machine
        ServiceOwnerSid = $owner
        ServiceImage = $serviceImage
        Command = 'verify-application'
        TimeoutSeconds = $TimeoutSeconds
    }
    if ($PSCmdlet.ParameterSetName -eq 'Decline') {
        if (-not $DeclineReview) { throw 'Select -DeclineReview to decline the request.' }
        $maintenance.Command = 'decline-application-review'
        $maintenance.ScopeId = $ReviewVaultId
        $maintenance.ReviewTicket = $ReviewTicket
        $registration = Invoke-MexasafeScopedMaintenance @maintenance
        if ($registration.ExitCode -ne 0) {
            throw "Mexasafe could not decline this app review (Windows exit $($registration.ExitCode), service detail $($registration.ServiceSpecificExitCode))."
        }
        [pscustomobject] @{ ReviewTicket = $ReviewTicket; Result = 'ApplicationReviewDeclined' }
        return
    }
    $maintenance.ScopeId = $ProfileId
    if ($PSCmdlet.ParameterSetName -eq 'Candidate') {
        $null = Get-StoppedMexasafeService $serviceImage
        $candidate = Read-InstallPolicy $CandidatePolicyPath $CandidatePolicySha256
        Assert-InstallPolicyImages $candidate $destination $format
        $policyKey = $machine.OpenSubKey('SOFTWARE\Mexasafe\BrokerPolicy', $true)
        if ($null -eq $policyKey) { throw 'The installed broker policy key is missing.' }
        Assert-ProtectedRegistryKey $policyKey "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;$owner)"
        if ($Apply) {
            $active = Read-ExpectedApplicationPolicy $policyKey $ExpectedInstalledPolicySha256
            Assert-OnlySelectedApplicationProfileChanged $active $candidate $ProfileId
        }
        $policyKey.SetValue('ApplicationPolicyCandidate', $candidate, [Microsoft.Win32.RegistryValueKind]::Binary)
        $stagedCandidate = $true
        $policyKey.Flush()
        $maintenance.Command = 'verify-application-candidate'
        $maintenance.PolicySha256 = $CandidatePolicySha256
        if ($ReviewTicket) {
            $maintenance.Command = 'verify-application-review'
            $maintenance.ReviewVaultId = $ReviewVaultId
            $maintenance.ReviewTicket = $ReviewTicket
            if ($ReviewedInstallerSha256) {
                $maintenance.ReviewedInstallerSha256 = $ReviewedInstallerSha256
            }
        }
    }
    $registration = Invoke-MexasafeScopedMaintenance @maintenance
    $result = [pscustomobject] @{
        ProfileId = $ProfileId.ToLowerInvariant()
        Result = 'ApplicationProfileVerified'
        Reason = $null
        ConfirmedUtc = [DateTime]::UtcNow
    }
    if ($stagedCandidate) {
        $result | Add-Member -NotePropertyName CandidatePolicySha256 -NotePropertyValue ($CandidatePolicySha256.ToLowerInvariant())
    }
    if ($ReviewTicket) {
        $result | Add-Member -NotePropertyName ReviewTicket -NotePropertyValue ($ReviewTicket.ToLowerInvariant())
        $result | Add-Member -NotePropertyName ReviewVaultId -NotePropertyValue ($ReviewVaultId.ToLowerInvariant())
    }
    if ($registration.ExitCode -eq 0) {
        if ($Apply) {
            $null = Get-StoppedMexasafeService $serviceImage
            $active = Read-ExpectedApplicationPolicy $policyKey $ExpectedInstalledPolicySha256
            $verified = $policyKey.GetValue('ApplicationPolicyCandidate')
            if ($verified -isnot [byte[]] -or (Get-ApplicationPolicySha256 $verified) -ine $CandidatePolicySha256) {
                throw 'The staged application policy changed after verification.'
            }
            if ($format -ge 5 -and (Test-MexasafePolicyUsesCompanion $verified) -and
                (!(Test-MexasafePolicyUsesCompanion $active) -or
                    $null -eq (Get-MexasafeCompanionRuntime $serviceImage))) {
                Initialize-ApplicationReviewCompanionRuntime $key $serviceImage $owner $PSCommandPath
                $null = Get-StoppedMexasafeService $serviceImage
                $null = Read-ExpectedApplicationPolicy $policyKey $ExpectedInstalledPolicySha256
            } elseif ($format -ge 5 -and (Test-MexasafePolicyUsesSignedInWorkspaceDesktop $verified) -and
                $null -eq (Get-MexasafeCompanionRuntime $serviceImage)) {
                $signature = Get-AuthenticodeSignature -LiteralPath $PSCommandPath
                if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) {
                    throw 'Applying the first signed-in Contained workspace profile requires a signed release review tool.'
                }
                Register-MexasafeCompanionRuntime $serviceImage $owner -IfMissing
                $null = Get-StoppedMexasafeService $serviceImage
                $null = Read-ExpectedApplicationPolicy $policyKey $ExpectedInstalledPolicySha256
            }
            try {
                $policyKey.SetValue('Configuration', $verified, [Microsoft.Win32.RegistryValueKind]::Binary)
                $policyKey.Flush()
                $null = Read-ExpectedApplicationPolicy $policyKey $CandidatePolicySha256
            } catch {
                throw 'Application policy publication is unconfirmed. Inspect the protected configuration before starting the service.'
            }
            $result.Result = 'ApplicationProfileApplied'
        }
        $result
    } elseif ($registration.ExitCode -eq 1066) {
        $reason = switch ([uint32]$registration.ServiceSpecificExitCode) {
            1 { 'ProfileIncomplete' }
            2 { 'ImageMissing' }
            3 { 'ImageChanged' }
            4 { 'ImageUnverified' }
            5 { 'PublisherUnverified' }
            6 { 'DependencyUnverified' }
            7 { 'WorkspaceUnavailable' }
            8 { 'ProfileMissing' }
            9 { 'PolicyUnavailable' }
            10 { 'WorkspaceStorageFull' }
            11 { 'ApplicationReviewMismatch' }
            default { throw "The result of application profile verification is unconfirmed (service detail $($registration.ServiceSpecificExitCode))." }
        }
        $result.Result = 'ApplicationProfileRejected'
        $result.Reason = $reason
        Write-Output $result
        throw "Mexasafe rejected application profile $ProfileId ($reason)."
    } else {
        throw "The result of application profile verification is unconfirmed (Windows exit $($registration.ExitCode))."
    }
} finally {
    if ($null -ne $policyKey) {
        try {
            if ($stagedCandidate) {
                $policyKey.DeleteValue('ApplicationPolicyCandidate', $false)
                $policyKey.Flush()
            }
        } catch {
            Write-Warning 'Could not remove the staged application policy review value.' -WarningAction Continue
        } finally {
            $policyKey.Dispose()
        }
    }
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
