param(
    [string]$Template = 'installer.sh.in',
    [string]$Output = 'install.sh'
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$utf8 = New-Object System.Text.UTF8Encoding($false)
$templatePath = (Resolve-Path -LiteralPath $Template).Path
$outputPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot $Output))
if ($templatePath -eq $outputPath) { throw 'Output must differ from template' }
$content = [IO.File]::ReadAllText($templatePath).Replace("`r`n", "`n")
$marker = "`n__ARCHIVE__`n"
$index = $content.IndexOf($marker)
if ($index -lt 0) { throw 'Archive marker not found in template' }
$header = $content.Substring(0, $index + $marker.Length)
$version = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'VERSION')).Trim()
if ($header.Contains('@VPNB_VERSION@')) {
    $header = $header.Replace('@VPNB_VERSION@', $version)
} else {
    $header = $header.Replace('3.14.0', $version)
}
$archive = Join-Path $env:TEMP ('vpnb-' + [guid]::NewGuid().ToString('N') + '.tar.gz')
try {
    $files = @('src', 'Dockerfile', 'go.mod', 'go.sum', 'VERSION', 'GATEWAY_VERSION',
        'config.example.yaml', '.env.example', '.dockerignore', 'docker-compose.yml',
        'docker-compose.panel.yml', 'docker-compose.endnode.yml', 'docker-compose.wg.yml',
        'README.md', 'DOCUMENTATION.md', 'CHANGES.md', 'LICENSE', 'smoke-test.sh',
        'build-installer.ps1', 'installer.sh.in')
    # Linux shell scripts and version comparisons require LF, even when Git
    # checked out the project with Windows CRLF line endings.
    foreach ($file in @('VERSION', 'GATEWAY_VERSION', 'smoke-test.sh')) {
        $path = Join-Path $PSScriptRoot $file
        $value = [IO.File]::ReadAllText($path).Replace("`r`n", "`n")
        [IO.File]::WriteAllText($path, $value, $utf8)
    }
    & tar -czf $archive -- @files
    if ($LASTEXITCODE -ne 0) { throw 'tar failed' }
    $encoded = [Convert]::ToBase64String([IO.File]::ReadAllBytes($archive))
    $lines = [regex]::Matches($encoded, '.{1,76}') | ForEach-Object { $_.Value }
    [IO.File]::WriteAllText($outputPath, $header + ($lines -join "`n") + "`n", $utf8)
    Write-Output "Built $outputPath (version $version)"
} finally {
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
}
