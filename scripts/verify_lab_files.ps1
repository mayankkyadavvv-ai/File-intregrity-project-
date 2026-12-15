<#
  Standalone SHA-256 hashing script using PowerShell Get-FileHash.
  Usage:
    .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files
    .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files\demo.txt -OutCsv .\reports\ps_hashes.csv
#>

param(
    [string]$Path = (Join-Path (Split-Path $PSScriptRoot -Parent) "sample_lab_files"),
    [string]$OutCsv = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Path)) {
    Write-Error "Target path not found: $Path"
    exit 1
}

$item = Get-Item -LiteralPath $Path
$files = if ($item.PSIsContainer) {
    Get-ChildItem -LiteralPath $item.FullName -File | Sort-Object Name
} else {
    @($item)
}

if ($files.Count -eq 0) {
    Write-Warning "No files found in: $($item.FullName)"
    exit 0
}

$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$records = foreach ($file in $files) {
    $res = Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256
    [PSCustomObject]@{
        FileName     = $file.Name
        FilePath     = $file.FullName
        SizeBytes    = $file.Length
        LastModified = $file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")
        Algorithm    = $res.Algorithm
        SHA256Hash   = $res.Hash
        CheckedAt    = $timestamp
    }
}

$records | Format-Table FileName, SizeBytes, Algorithm, SHA256Hash, CheckedAt -AutoSize

if (-not [string]::IsNullOrWhiteSpace($OutCsv)) {
    $outDir = Split-Path -Parent $OutCsv
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $records | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
    Write-Output "Saved SHA-256 hash records to: $OutCsv"
}
