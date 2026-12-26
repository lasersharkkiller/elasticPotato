<#
.SYNOPSIS
  Regression test for the fidelity-index lookups in agentic\ElasticAlertAgent.psm1.

.DESCRIPTION
  Uses a small made-up index in a temp folder, so it needs no corpus, network or
  credentials. Exits 1 if any check fails.

    1. Lists the module knows by a dotted name load from the builder's file names.
    2. L (the list of legitimate names) is counted, not cast to a number.
    3. Tables keyed by observed names are never read with .Keys / .Values / .Count,
       which return the wrong thing when an item has one of those names.

.EXAMPLE
  .\tools\tests\Test-FidelityLookups.ps1
#>
param([string]$ModulePath = (Join-Path $PSScriptRoot '..\..\agentic\ElasticAlertAgent.psm1'))

$ErrorActionPreference = 'Stop'
$script:fails = 0
function Assert-That([bool]$Ok, [string]$What) {
    if ($Ok) { Write-Host "  PASS $What" } else { Write-Host "  FAIL $What" -ForegroundColor Red; $script:fails++ }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ("fidtest-" + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $root)
try {
    function New-Entry([int]$M, [int]$G, [int]$Points, $L) {
        [ordered]@{ M = $M; G = $G; S = 90; U = $false; R = $false; L = $L; RiskScore = 0.9; Confidence = 0.8; PMI = 0.5; Score100 = 90; VerdictPoints = $Points }
    }
    $lists = @{
        'mitre-technique' = @{ 'T1486' = (New-Entry 40 10 10 @('a.exe', 'b.exe')) }
        'cert-status'     = @{ 'SignedVerified' = (New-Entry 40 10 3 @()) }
        'cert-publisher'  = @{ 'contoso ltd' = (New-Entry 40 10 4 @('one.exe')) }
        'win-api'         = @{ 'virtualallocex' = (New-Entry 40 10 9 @('a.exe')) }
        'process'         = @{ 'old.exe' = (New-Entry 40 10 5 7) }
    }
    foreach ($n in $lists.get_Keys()) { $lists[$n] | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $root "fidelity-$n.json") -Encoding UTF8 }
    @{ schema_version = 2; scoring = @{ calibration_passed = $true } } | ConvertTo-Json -Depth 5 |
        Set-Content (Join-Path $root 'fidelity-manifest.json') -Encoding UTF8

    Import-Module $ModulePath -Force -DisableNameChecking
    [void](Import-FidelityIndices -BaselineRoot $root)

    Write-Host '1. List names'
    foreach ($c in @(
            @('mitre.technique', 'T1486', 10), @('mitre.technique', 'T1486.001', 10), @('mitre-technique', 'T1486', 10),
            @('cert.status', 'SignedVerified', 3), @('cert.publisher', 'Contoso Ltd.', 4))) {
        $r = Get-ArtifactRiskScore -Value $c[1] -Dimension $c[0]
        Assert-That ($r.FoundInIndex -and $r.VerdictPoints -eq $c[2]) "$($c[1]) as '$($c[0])' is found with $($c[2]) points"
    }
    $api = Get-ArtifactRiskScore -Value 'VirtualAllocEx' -Dimension 'behavior.win_api_call'
    Assert-That ($api.FoundInIndex -and $api.VerdictPoints -eq 0 -and -not $api.U) 'a Windows API name is found but still carries no points'
    Assert-That (-not (Get-ArtifactRiskScore -Value 'T9999' -Dimension 'mitre.technique').FoundInIndex) 'an unknown technique is still not found'

    Write-Host '2. Legitimate names'
    $ErrorActionPreference = 'Continue'; $Error.Clear()
    $two  = Get-ArtifactRiskScore -Value 'T1486' -Dimension 'mitre.technique'
    $one  = Get-ArtifactRiskScore -Value 'contoso ltd' -Dimension 'cert.publisher'
    $none = Get-ArtifactRiskScore -Value 'SignedVerified' -Dimension 'cert.status'
    $num  = Get-ArtifactRiskScore -Value 'old.exe' -Dimension 'process'
    Assert-That ($Error.Count -eq 0) 'no errors while reading L'
    Assert-That ($two.L -eq 2 -and ($two.LegitNames -join ',') -eq 'a.exe,b.exe') 'two names: counted and returned'
    Assert-That ($one.L -eq 1 -and @($one.LegitNames).Count -eq 1) 'one name: counted and returned'
    Assert-That ($none.L -eq 0 -and @($none.LegitNames).Count -eq 0) 'no names: zero'
    Assert-That ($num.L -eq 7 -and @($num.LegitNames).Count -eq 0) 'a number from the older format still works'

    Write-Host '3. Tables keyed by observed names'
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $ModulePath).Path, [ref]$tokens, [ref]$errs)
    Assert-That ($errs.Count -eq 0) 'the module parses'
    $tables = '$IndicatorsByDimension', '$itemMap', '$indByDim', '$script:_indByDimCache', '$perProcArt'
    $bad = @($ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.MemberExpressionAst] -and
                $n -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $n.Member.Extent.Text -in 'Keys', 'Values', 'Count' -and $n.Expression.Extent.Text -in $tables }, $true) |
            ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Extent.Text)" })
    Assert-That ($bad.Count -eq 0) "none is read with .Keys, .Values or .Count $($bad -join '; ')"
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:fails) { Write-Host "$script:fails check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed'; exit 0
