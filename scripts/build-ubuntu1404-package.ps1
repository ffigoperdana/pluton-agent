param(
    # Receives the package, its installer and SHA256SUMS. Ignored by Git by default.
    [string]$OutputDirectory = 'release/ubuntu-14.04'
)
# Builds the Ubuntu 14.04 package from the committed HEAD in a current Linux container.
# Local build only: nothing is published and no Agent is contacted.
$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (& git -C $repository status --porcelain --untracked-files=normal) {
    throw 'The checkout has uncommitted changes. The package must come from one reviewed commit.'
}
$commit = & git -C $repository rev-parse --verify 'HEAD^{commit}'
$date = & git -C $repository log -1 --format=%ct $commit
if ($commit -notmatch '^[a-f0-9]{40}$' -or $date -notmatch '^[0-9]+$') { throw 'The source commit could not be read.' }
$output = if ([IO.Path]::IsPathRooted($OutputDirectory)) { $OutputDirectory } else { Join-Path $repository $OutputDirectory }
$snapshot = Join-Path $repository "tmp/ubuntu1404-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $snapshot | Out-Null
try {
    & git -C $repository archive --format=tar "--output=$snapshot.tar" $commit
    if ($LASTEXITCODE -ne 0) { throw 'Source export failed.' }
    # Windows bsdtar: a Git-for-Windows tar on PATH treats "C:" as a remote host.
    $tar = if ($env:OS -eq 'Windows_NT') { Join-Path $env:SystemRoot 'System32\tar.exe' } else { 'tar' }
    & $tar -xf "$snapshot.tar" -C $snapshot
    if ($LASTEXITCODE -ne 0) { throw 'Source extraction failed.' }
    & docker build --progress=plain --file (Join-Path $snapshot 'installers/ubuntu-14.04/Dockerfile') --target package `
        --build-arg "SOURCE_COMMIT=$commit" --build-arg "SOURCE_DATE_EPOCH=$date" `
        --output "type=local,dest=$output" $snapshot
    if ($LASTEXITCODE -ne 0) { throw 'The package build failed.' }
    Write-Output "Built from commit $commit in ${output}:"
    Get-Content (Join-Path $output 'SHA256SUMS')
} finally {
    Remove-Item -LiteralPath "$snapshot.tar" -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $snapshot -Recurse -Force -ErrorAction SilentlyContinue
}
