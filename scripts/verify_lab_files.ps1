<#
.SYNOPSIS
    Compute SHA-256 hashes of lab files using built-in PowerShell Get-FileHash.

.DESCRIPTION
    Standalone demonstration script for ABES Engineering College Project No. 14
    ("File-Integrity Verification"). Computes SHA-256 digests in read-only mode
    and optionally exports results to a CSV file.

.EXAMPLE
    .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files
    .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files\demo.txt -OutCsv .\reports\ps_hashes.csv
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Path = (Join-Path (Split-Path $PSScriptRoot -Parent) "sample_lab_files"),

    [Parameter(Mandatory = $false)]
    [string]$OutCsv = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Path)) {
    Write-Error "Target path not found: $Path"
    exit 1
}

$item = Get-Item -LiteralPath $Path
if ($item.PSIsContainer) {
    $files = Get-ChildItem -LiteralPath $item.FullName -File | Sort-Object Name
}
else {
    $files = @($item)
}

if ($files.Count -eq 0) {
    Write-Warning "No files found in: $($item.FullName)"
    exit 0
}

$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$records = foreach ($file in $files) {
    $hashResult = Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256
    [PSCustomObject]@{
        FileName     = $file.Name
        FilePath     = $file.FullName
        SizeBytes    = $file.Length
        LastModified = $file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")
        Algorithm    = $hashResult.Algorithm
        SHA256Hash   = $hashResult.Hash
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
