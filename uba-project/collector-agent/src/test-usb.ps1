$evts = Get-WinEvent -LogName 'Microsoft-Windows-DriverFrameworks-UserMode/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 2004, 2006 }
foreach ($evt in $evts) {
    Write-Output "ID: $($evt.Id)"
    $xml = [xml]$evt.ToXml()
    Write-Output $xml.InnerXml
}
