# Complete validation of the Ubuntu 14.04 package from the committed HEAD: the Agent
# suite on a current Linux and on Ubuntu 14.04, then the real life cycle in booted
# virtual machines with kernels 3.13 and 4.4. Disposable containers only: no live
# Agent, no published port, no Docker socket. Needs about 6 GB of memory for Docker.
$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$id = [Guid]::NewGuid().ToString('N')
$work = Join-Path $repository "tmp/ubuntu1404-validation-$id"
$cache = Join-Path $repository 'tmp/ubuntu1404-images'
$encoding = New-Object System.Text.UTF8Encoding($false)
New-Item -ItemType Directory -Force -Path "$work/packages", $cache | Out-Null
$containers = @()
$images = @("ubuntu1404-suite-current:$id", "ubuntu1404-suite:$id", "ubuntu1404-vm:$id")

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "docker $($args[0]) failed." }
}
# Test-only packages: the same source with another version, and one that cannot run.
function New-VariantPackage([string]$Name, [int]$PatchOffset, [string]$CommitDigit, [bool]$Broken) {
    $source = Join-Path $work "source-$Name"
    Copy-Item -LiteralPath (Join-Path $work 'source') -Destination $source -Recurse
    $version = (Get-Content (Join-Path $source 'package.json') -Raw | ConvertFrom-Json).version
    $parts = $version.Split('.')
    $changed = "$($parts[0]).$($parts[1]).$([int]$parts[2] + $PatchOffset)"
    foreach ($file in 'package.json', 'agent/package.json', 'agent/src/inventory.ts') {
        $path = Join-Path $source $file
        [IO.File]::WriteAllText($path, [IO.File]::ReadAllText($path).Replace("`"$version`"", "`"$changed`""), $encoding)
    }
    if ($Broken) {
        $path = Join-Path $source 'agent/src/runtime.ts'
        $start = "export async function run(config: AgentConfig): Promise<void> {`n"
        $text = [IO.File]::ReadAllText($path)
        if (-not $text.Contains($start)) { throw 'The broken test package could not be prepared.' }
        [IO.File]::WriteAllText($path, $text.Replace($start, "$start  if (process.env.PLUTON_SERVER_URL) throw new Error(`"synthetic start failure`");`n"), $encoding)
    }
    Invoke-Docker build --quiet --file "$source/installers/ubuntu-14.04/Dockerfile" --target package `
        --build-arg "SOURCE_COMMIT=$($CommitDigit * 40)" --build-arg SOURCE_DATE_EPOCH=0 --output "type=local,dest=$work/packages/$Name" $source
}

try {
    & (Join-Path $PSScriptRoot 'build-ubuntu1404-package.ps1') -OutputDirectory "$work/packages/current"
    & git -C $repository archive --format=tar "--output=$work/source.tar" HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Source export failed.' }
    New-Item -ItemType Directory -Path "$work/source" | Out-Null
    $tar = if ($env:OS -eq 'Windows_NT') { Join-Path $env:SystemRoot 'System32\tar.exe' } else { 'tar' }
    & $tar -xf "$work/source.tar" -C "$work/source"
    if ($LASTEXITCODE -ne 0) { throw 'Source extraction failed.' }
    New-VariantPackage 'next' 1 'b' $false
    New-VariantPackage 'broken' 2 'c' $true

    $suite = "$work/source/tests/ubuntu-14.04/Dockerfile"
    Invoke-Docker build --quiet --file $suite --target current --tag $images[0] "$work/source"
    Invoke-Docker build --quiet --file $suite --target ubuntu-1404 --tag $images[1] "$work/source"
    Invoke-Docker build --quiet --file "$work/source/tests/ubuntu-14.04/vm/Dockerfile" --tag $images[2] "$work/source/tests/ubuntu-14.04"
    Invoke-Docker run --rm --user 0 --volume "${work}:/out" $images[1] tar -cf /out/suite.tar --exclude=node_modules `
        /workspace /patched /opt/pluton-agent/bin /opt/pluton-phase5-tools /usr/lib/postgresql/17

    # Independent runs side by side, in two rounds to limit the memory in use.
    $mounts = @('--volume', "$work/packages:/packages:ro", '--volume', "${work}:/suite:ro", '--volume', "${cache}:/cache", $images[2])
    $rounds = @(
        [ordered]@{
            'suite-debian-12'       = @('--network', 'none', $images[0])
            'suite-ubuntu-14.04'    = @('--network', 'none', $images[1])
            'lifecycle-kernel-3.13' = $mounts + @('3.13', 'lifecycle')
            'lifecycle-kernel-4.4'  = $mounts + @('4.4', 'lifecycle')
        },
        [ordered]@{
            'suite-kernel-3.13-part-1' = $mounts + @('3.13', 'suite', '1/4')
            'suite-kernel-3.13-part-2' = $mounts + @('3.13', 'suite', '2/4')
            'suite-kernel-3.13-part-3' = $mounts + @('3.13', 'suite', '3/4')
            'suite-kernel-3.13-part-4' = $mounts + @('3.13', 'suite', '4/4')
        }
    )
    $failed = @()
    foreach ($round in $rounds) {
        $started = @()
        foreach ($name in $round.Keys) {
            $started += "ubuntu1404-$name-$id"
            $containers += $started[-1]
            $arguments = @('run', '--detach', '--name', $started[-1]) + $round[$name]
            Invoke-Docker @arguments | Out-Null
        }
        foreach ($container in $started) {
            $code = & docker wait $container
            Write-Output "===== $container (exit $code)"
            & docker logs $container
            if ($code -ne '0') { $failed += $container }
        }
    }
    if ($failed) { throw "Ubuntu 14.04 validation failed: $($failed -join ', ')" }
    Write-Output 'PASS Ubuntu 14.04: Agent suites and both life cycles. Compare the suite counts above; no hardware host was tested.'
} finally {
    if ($id -notmatch '^[a-f0-9]{32}$') { throw 'Unsafe fixture identity.' }
    foreach ($container in $containers) { & docker rm --force $container | Out-Null }
    foreach ($image in $images) { if (& docker images -q $image) { & docker image rm $image | Out-Null } }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
