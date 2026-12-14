<#
.SYNOPSIS
    Exports Sysmon (1, 3, 11) and Security 4625 events to JSON Lines for evaluation/replay.py.

.EXAMPLE
    .\Export-LabTelemetry.ps1 -Since (Get-Date).AddHours(-6) -Output .\lab-sysmon.jsonl
#>
[CmdletBinding()]
param(
    [datetime] $Since = (Get-Date).AddHours(-24),
    [string] $Output = (Join-Path $PSScriptRoot 'lab-sysmon.jsonl')
)
$ErrorActionPreference = 'Stop'
Remove-Item $Output -ErrorAction SilentlyContinue

function Export-Events($filter) {
    Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue | ForEach-Object {
        $xml = [xml] $_.ToXml()
        $data = [ordered]@{}
        foreach ($node in $xml.Event.EventData.Data) { $data[$node.Name] = $node.'#text' }
        $record = [ordered]@{
            EventID = $_.Id
            TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
            EventRecordID = $_.RecordId
            Computer = $_.MachineName
            EventData = $data
        }
        ($record | ConvertTo-Json -Compress -Depth 4) | Add-Content -Path $Output -Encoding UTF8
    }
}

Export-Events @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3, 11; StartTime = $Since }
Export-Events @{ LogName = 'Security'; Id = 4625; StartTime = $Since }
Write-Host "Wrote $((Get-Content $Output).Count) events to $Output"
