# Run from the elevated installer before starting the service.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$log = 'Application'

foreach ($source in @('MexasafeAudit', 'MexasafeApplications')) {
    if ([System.Diagnostics.EventLog]::SourceExists($source, '.')) {
        $registered = [System.Diagnostics.EventLog]::LogNameFromSourceName($source, '.')
        if ($registered -ine $log) {
            throw "The event source $source is registered to a different log."
        }
    } else {
        $registration = [System.Diagnostics.EventSourceCreationData]::new($source, $log)
        [System.Diagnostics.EventLog]::CreateEventSource($registration)
    }
}
