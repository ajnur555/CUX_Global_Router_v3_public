param([switch]$Apply)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$files = foreach ($item in Get-CuxPortableSourceFiles $projectRoot) {
    $relative = (Get-CuxRelativePath $projectRoot $item.FullName).Replace('\', '/')
    [ordered]@{ path = $relative; sha256 = (Get-CuxSha256 $item.FullName); size = $item.Length }
}
$manifest = [ordered]@{
    schema_version = 1
    kit_version = '3.0.0'
    generated_at = [DateTimeOffset]::UtcNow.ToString('o')
    source_root = 'portable-project-relative'
    files = @($files)
}
$json = ($manifest | ConvertTo-Json -Depth 6).Replace("`r`n", "`n")
if ($Apply) {
    Write-CuxAtomicText -Path (Join-Path $projectRoot 'manifest.json') -Text ($json + "`n")
    Write-Output (Join-Path $projectRoot 'manifest.json')
} else {
    $json
}
