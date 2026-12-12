param([string]$At = '01:00', [switch]$Register)
$ErrorActionPreference = 'Stop'
if ($At -notmatch '^([01][0-9]|2[0-3]):[0-5][0-9]$') { throw 'Use HH:mm local time' }
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$pythonPath = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonPath)) { throw 'Create the local Python environment first' }
$taskName = 'Glebzhan-VERIX-MEMORY-Offline-Backup'
$proposal = [ordered]@{
    task_name = $taskName
    at_local_time = $At
    timezone = [TimeZoneInfo]::Local.Id
    executable = $pythonPath
    arguments = '-m scripts.daily_backup'
    working_directory = $repoRoot
    effect = 'Stop this project during offline dump; then restore API and check dump in a separate database'
    missed_run = 'Not automatically run outside the selected window'
    retention = 'Keep 7 daily and 4 weekly verified backups; delete only recognized older backup files'
    registered = [bool]$Register
}
if ($Register) {
    $action = New-ScheduledTaskAction -Execute $pythonPath -Argument $proposal.arguments -WorkingDirectory $repoRoot
    $trigger = New-ScheduledTaskTrigger -Daily -At $At
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Description 'VERIX MEMORY isolated offline backup and verified restore' | Out-Null
    $proposal.actual_task_state = (Get-ScheduledTask -TaskName $taskName).State.ToString()
}
$proposal | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $repoRoot 'reports\BACKUP_SCHEDULE_PROPOSAL.json') -Encoding utf8
$proposal | ConvertTo-Json -Depth 4
