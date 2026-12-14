$Servers = Get-Content ".\servers.txt"
$Date = Get-Date -Format "yyyy-MM-dd_HHmmss"
$OutputFolder = ".\EventLogs_$Date"

New-Item -Path $OutputFolder -ItemType Directory -Force

foreach ($Server in $Servers) {
    Write-Host "Processing $Server..." -ForegroundColor Yellow
    
    $ServerFolder = "$OutputFolder\$Server"
    New-Item -Path $ServerFolder -ItemType Directory -Force
    
    try {
        # Get all errors and warnings from System and Application logs
        $Events = Invoke-Command -ComputerName $Server -ScriptBlock {
            Get-WinEvent -FilterHashtable @{
                LogName = 'System', 'Application'
                Level = 2,3  # 2=Error, 3=Warning
                StartTime = (Get-Date).AddDays(-7)
            } -ErrorAction SilentlyContinue
        }
        
        # Export to CSV for easy review
        $Events | Select-Object TimeCreated, LevelDisplayName, ProviderName, Id, Message | 
            Export-Csv "$ServerFolder\${Server}_Errors_Warnings.csv" -NoTypeInformation
        
        # Create HTML report
        $Events | Select-Object TimeCreated, LevelDisplayName, ProviderName, Id, Message |
            ConvertTo-Html -Title "$Server Event Log Report" -PreContent "<h1>$Server - Errors & Warnings</h1>" |
            Out-File "$ServerFolder\${Server}_Report.html"
        
        Write-Host "? $Server completed - $($Events.Count) events" -ForegroundColor Green
        
    } catch {
        Write-Host "? $Server failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host "`nComplete! Output: $OutputFolder" -ForegroundColor Cyan

# After the foreach loop completes, create master report
Write-Host "`nGenerating master report..." -ForegroundColor Cyan

$AllEvents = @()

foreach ($Server in $Servers) {
    $ServerFolder = "$OutputFolder\$Server"
    $CsvFile = "$ServerFolder\${Server}_Errors_Warnings.csv"
    
    if (Test-Path $CsvFile) {
        $ServerEvents = Import-Csv $CsvFile | 
            Select-Object @{N='Server';E={$Server}}, TimeCreated, LevelDisplayName, ProviderName, Id, Message
        $AllEvents += $ServerEvents
    }
}

# Sort by severity (Error first) then by time (newest first)
$SortedEvents = $AllEvents | Sort-Object @{Expression={if($_.LevelDisplayName -eq "Error"){1}else{2}}}, @{Expression={$_.TimeCreated};Descending=$true}

# Take top 100 most critical issues
$TopIssues = $SortedEvents | Select-Object -First 100

# Generate master HTML report
$HTML = @"
<!DOCTYPE html>
<html>
<head>
    <title>Critical Issues - All Servers</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        h1 { color: #d9534f; }
        table { border-collapse: collapse; width: 100%; margin-top: 20px; }
        th { background-color: #333; color: white; padding: 10px; text-align: left; }
        td { border: 1px solid #ddd; padding: 8px; }
        tr:nth-child(even) { background-color: #f2f2f2; }
        .error { background-color: #f8d7da; }
        .warning { background-color: #fff3cd; }
    </style>
</head>
<body>
    <h1>Top 100 Critical Issues - All Servers</h1>
    <p>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
    <p>Total Errors/Warnings: $($AllEvents.Count)</p>
    <table>
        <tr>
            <th>Server</th>
            <th>Time</th>
            <th>Severity</th>
            <th>Source</th>
            <th>Event ID</th>
            <th>Message</th>
        </tr>
"@

foreach ($Event in $TopIssues) {
    $RowClass = if ($Event.LevelDisplayName -eq "Error") { "error" } else { "warning" }
    $HTML += @"
        <tr class="$RowClass">
            <td>$($Event.Server)</td>
            <td>$($Event.TimeCreated)</td>
            <td>$($Event.LevelDisplayName)</td>
            <td>$($Event.ProviderName)</td>
            <td>$($Event.Id)</td>
            <td>$($Event.Message)</td>
        </tr>
"@
}

$HTML += @"
    </table>
</body>
</html>
"@

$HTML | Out-File "$OutputFolder\MASTER_REPORT.html"

Write-Host "? Master report created: $OutputFolder\MASTER_REPORT.html" -ForegroundColor Green
Write-Host "`nComplete! Output: $OutputFolder" -ForegroundColor Cyan

# Open the master report automatically
Start-Process "$OutputFolder\MASTER_REPORT.html"