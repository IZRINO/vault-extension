[CmdletBinding()]
param(
    [ValidateSet('All', 'Release', 'Candidate', 'W1', 'W2', 'H1', 'H3')]
    [string]$Stage = 'All',
    [switch]$Preview
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$guidePath = Join-Path $repoRoot 'docs\wave-3\manual-signoff-wizard.md'
$officialZip = '8290651e647bc8b5bb4d009a6c5e65b60b116dfd147509aac7799af3a9e3932a'
$guide = Get-Content -LiteralPath $guidePath -Raw -Encoding UTF8
$sections = [regex]::Matches($guide, '(?ms)^## (?<id>Release|Candidate|W1|W2|H1|H3) - (?<title>[^\r\n]+)\r?\n(?<content>.*?)(?=^## |\z)')
$stages = @(
    foreach ($section in $sections) {
        $id = $section.Groups['id'].Value
        if ($Stage -ne 'All' -and $Stage -ne $id) { continue }
        $prefix = [regex]::Escape($id)
        $items = [regex]::Matches($section.Groups['content'].Value,
            "(?m)^\| (?<id>$prefix-[a-z0-9-]+) \| (?<action>[^|\r\n]+) \| (?<evidence>[^|\r\n]+) \|")
        if ($items.Count -eq 0) { throw "Missing sign-off items for $id" }
        [pscustomobject]@{
            Id = $id
            Title = $section.Groups['title'].Value
            Items = $items
        }
    }
)
if ($stages.Count -eq 0 -or ($Stage -eq 'All' -and $stages.Count -ne 6)) {
    throw 'The stage headings in the Markdown guide do not match the wizard.'
}

if ($Preview) {
    Write-Output $guidePath
    foreach ($current in $stages) {
        Write-Output ('{0} - {1} ({2})' -f $current.Id, $current.Title, $current.Items.Count)
        foreach ($item in $current.Items) {
            Write-Output ('  {0}  {1}' -f $item.Groups['id'].Value, $item.Groups['action'].Value)
        }
    }
    return
}

function Read-Allowed([string]$Prompt, [string]$Pattern, [switch]$Required) {
    while ($true) {
        $value = (Read-Host $Prompt).Trim()
        if (!$Required -and $value.Length -eq 0) { return '' }
        if ($value -cmatch $Pattern) { return $value }
        Write-Host 'Invalid format. Use only the value requested.' -ForegroundColor Yellow
    }
}

Write-Host 'Wave 3 manual sign-off'
Write-Host $guidePath
Write-Host 'Enter release metadata, statuses and evidence IDs only. Use browser and Windows dialogs for credentials.'
if ((Read-Host 'Start recording [Y/N]') -ne 'Y') { return }

$results = Join-Path $repoRoot 'test-results\manual-signoff'
[void][System.IO.Directory]::CreateDirectory($results)
$recordName = 'signoff-{0}-{1}.md' -f [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'), [Guid]::NewGuid().ToString('N').Substring(0,8)
$recordPath = Join-Path $results $recordName
$encoding = New-Object System.Text.UTF8Encoding($false)
$timestamp = [DateTime]::UtcNow.ToString('u')
[System.IO.File]::WriteAllLines($recordPath, @('# Wave 3 sign-off', '', ('UTC {0}' -f $timestamp), ''), $encoding)
$states = @{ '1' = 'Pass'; '2' = 'Fail'; '3' = 'Skip'; '' = 'Pending' }
$counts = [ordered]@{ Pass = 0; Fail = 0; Skip = 0; Pending = 0 }
$edgeVersion = Read-Allowed 'Edge version (digits and dots, blank if unavailable)' '^\d{1,5}(\.\d{1,5}){2,3}$'
$heliumVersion = Read-Allowed 'Helium version (digits and dots, blank if unavailable)' '^\d{1,5}(\.\d{1,5}){2,3}$'
[System.IO.File]::AppendAllLines($recordPath, @(
    ('- Edge {0}' -f $edgeVersion),
    ('- Helium {0}' -f $heliumVersion),
    ''
), $encoding)

for ($stageIndex = 0; $stageIndex -lt $stages.Count; $stageIndex++) {
    $current = $stages[$stageIndex]
    $progress = '[{0}/{1}] {2} - {3}' -f ($stageIndex + 1), $stages.Count, $current.Id, $current.Title
    Write-Host ''
    Write-Host $progress -ForegroundColor Cyan
    $packageKind = $current.Id
    if ($packageKind -notin @('Release', 'Candidate')) {
        $selection = Read-Allowed 'Package [1 v0.2.1 / 2 Wave 3 candidate]' '^[12]$' -Required
        $packageKind = if ($selection -eq '1') { 'Release' } else { 'Candidate' }
    }
    if ($packageKind -eq 'Release') {
        Write-Host 'https://github.com/IZRINO/vault-extension/releases/tag/v0.2.1'
        Write-Host ('Expected SHA-256 {0}' -f $officialZip)
        $packageVersion = 'v0.2.1'
    } else {
        $packageVersion = Read-Allowed 'Candidate manifest version (digits and dots, blank if unavailable)' '^\d{1,5}(\.\d{1,5}){2,3}$'
    }
    $packageHash = Read-Allowed 'SHA-256 observed for this ZIP (64 hex characters, blank if unavailable)' '^[0-9a-fA-F]{64}$'

    $metadata = @(
        ('## {0} - {1}' -f $current.Id, $current.Title),
        '',
        ('- Package {0} {1}' -f $packageKind, $packageVersion),
        ('- ZIP SHA-256 {0}' -f $packageHash),
        '',
        '| Item | Result | Evidence ID |',
        '| --- | --- | --- |'
    )
    [System.IO.File]::AppendAllLines($recordPath, $metadata, $encoding)
    Write-Host 'Complete the actions in the matching section of the guide.'

    foreach ($item in $current.Items) {
        $id = $item.Groups['id'].Value
        Write-Host ''
        Write-Host ('{0}  {1}' -f $id, $item.Groups['action'].Value)
        Write-Host $item.Groups['evidence'].Value
        $choice = Read-Allowed 'Result [1 Pass / 2 Fail / 3 Skip / Enter Pending]' '^[123]$'
        if ($id -eq 'Release-zip' -and $choice -eq '1' -and $packageHash -ne $officialZip) {
            Write-Host 'The observed SHA-256 does not match the release. Recorded as Fail.' -ForegroundColor Yellow
            $choice = '2'
        }
        $evidenceId = Read-Allowed 'Sanitized evidence ID (E001, blank allowed)' '^E[0-9]{3,6}$'
        $result = $states[$choice]
        $counts[$result]++
        [System.IO.File]::AppendAllLines($recordPath, @(
            ('| {0} | {1} | {2} |' -f $id, $result, $evidenceId)
        ), $encoding)
    }
    [System.IO.File]::AppendAllLines($recordPath, @(''), $encoding)
}

Write-Host ''
foreach ($count in $counts.GetEnumerator()) {
    Write-Host ('{0} {1}' -f $count.Key, $count.Value)
}
Write-Host ('Local record {0}' -f $recordPath)
