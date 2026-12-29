[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('NewRoot', 'Prepare', 'Reset', 'Scheduler', 'Cleanup')]
    [string]$Action,
    [string]$TestBase,
    [string]$TestHome,
    [string]$RuntimeProjectRoot,
    [string]$TestHelpersRoot,
    [string]$HomeRoot,
    [string]$OriginalLegacyHomes
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-TestPython {
    $name = if ($IsWindows) { 'python' } else { 'python3' }
    (Get-Command $name -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
}

function Assert-TestDirectory([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not [IO.Path]::IsPathFullyQualified($Path) -or -not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw 'Provider test path is not an existing absolute directory.'
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Provider test directory is a link.' }
    if ($IsWindows) {
        $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $ownerSid = ([Security.Principal.NTAccount](Get-Acl -LiteralPath $Path -ErrorAction Stop).Owner).Translate([Security.Principal.SecurityIdentifier]).Value
        if ($ownerSid -ne $currentSid) { throw 'Provider test directory is not owned by this test process.' }
    } else {
        & (Get-TestPython) -I -B -c 'import os,stat,sys; p=sys.argv[1]; s=os.lstat(p); sys.exit(0 if stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and os.path.realpath(p) == p else 1)' ([IO.Path]::GetFullPath($Path))
        if ($LASTEXITCODE -ne 0) { throw 'Provider test directory ownership or canonical path is not verified.' }
    }
}

function Get-ProviderTestRoot {
    if ([string]::IsNullOrWhiteSpace($env:CUX_PROVIDER_TEST_ROOT) -or -not [IO.Path]::IsPathFullyQualified($env:CUX_PROVIDER_TEST_ROOT)) {
        throw 'CUX_PROVIDER_TEST_ROOT must name an absolute isolated test directory.'
    }
    $root = [IO.Path]::GetFullPath($env:CUX_PROVIDER_TEST_ROOT)
    $rootTrimmed = $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    $volumeRoot = [IO.Path]::GetPathRoot($root).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    $systemTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    if ($rootTrimmed -eq $volumeRoot -or $rootTrimmed -eq $systemTemp) { throw 'CUX_PROVIDER_TEST_ROOT is not an isolated non-root directory.' }
    Assert-TestDirectory $root
    $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
}

function Test-UnderProviderRoot([string]$Path, [string]$Root) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    $full.StartsWith($Root, $comparison)
}

function Get-IsolatedMachineRoot([string]$Root, [string]$ProjectRoot, [string]$CodexHome, [string]$TestHome, [string]$ProviderHomePath, [string]$TaskRoot) {
    foreach ($path in @($env:CUX_PROVIDER_TEST_ROOT, $ProviderHomePath, [Environment]::GetFolderPath('UserProfile'), $ProjectRoot, $CodexHome, $TestHome, $TaskRoot)) {
        if (-not (Test-UnderProviderRoot $path $Root)) { throw 'Provider test HOME or CODEX_HOME escaped CUX_PROVIDER_TEST_ROOT.' }
        Assert-TestDirectory ([IO.Path]::GetFullPath($path))
    }
    $machineTool = Join-Path $ProjectRoot 'cux-v3\tools\cux_handoff_machine.py'
    $machineOutput = @(& (Get-TestPython) -I -B $machineTool root)
    if ($LASTEXITCODE -ne 0 -or $machineOutput.Count -ne 1 -or -not (Test-UnderProviderRoot $machineOutput[0] $Root)) {
        throw 'Provider scheduler machine root is not verified inside CUX_PROVIDER_TEST_ROOT.'
    }
    $machineRoot = [IO.Path]::GetFullPath($machineOutput[0])
    Assert-TestDirectory $machineRoot
    $machineRoot
}

$providerTestRoot = Get-ProviderTestRoot

switch ($Action) {
    'NewRoot' {
        $testBase = Join-Path $providerTestRoot ('cux-v3-e2e-' + [Guid]::NewGuid().ToString('N'))
        if (-not (Test-UnderProviderRoot $testBase $providerTestRoot)) { throw 'E2E test destination escaped CUX_PROVIDER_TEST_ROOT.' }
        New-Item -ItemType Directory -Path $testBase -ErrorAction Stop | Out-Null
        Assert-TestDirectory $testBase
        $providerHomePath = Join-Path $testBase 'home'
        New-Item -ItemType Directory -Path $providerHomePath -ErrorAction Stop | Out-Null
        Assert-TestDirectory $providerHomePath
        [ordered]@{ test_root = $testBase; home = $providerHomePath } | ConvertTo-Json -Compress
    }
    'Prepare' {
        $machineRoot = Get-IsolatedMachineRoot $providerTestRoot $RuntimeProjectRoot $env:CODEX_HOME $TestHome $env:HOME $TestBase
        $providerStateRoot = Join-Path $machineRoot 'provider-scheduler'
        if (Test-Path -LiteralPath $providerStateRoot) { throw 'Antigravity scheduler test requires a cold isolated root.' }
        $code = @'
import json, os, pathlib, sys, uuid
base, runtime = map(pathlib.Path, sys.argv[1:])
os.environ.update(TMPDIR=str(base), TEMP=str(base), TMP=str(base))
sys.path.insert(0, str(runtime / 'cux-v3' / 'tools'))
from cux_artifacts_binding import bind

# These projects outlive this Python process. The E2E finally block owns their common parent.
contexts = {}
for name in ('invalid', 'empty', 'protected', 'exec', 'portable', 'supervisor', 'timeout'):
    project = base / ('provider-' + name)
    project.mkdir()
    home_name = 'supervisor' if name == 'timeout' else name
    home = runtime if name == 'portable' else base / ('codex-' + home_name)
    sessions = home / 'sessions'
    sessions.mkdir(parents=True, exist_ok=True)
    sid, pid = str(uuid.uuid4()), str(uuid.uuid4())
    root = str(project)
    (sessions / ('rollout-test-' + sid + '.jsonl')).write_text(json.dumps({'type': 'session_meta', 'payload': {
        'id': sid, 'session_id': sid, 'cwd': root, 'runtime_workspace_roots': [root]}}) + '\n', encoding='utf-8')
    os.environ.update(CODEX_HOME=str(home), CODEX_THREAD_ID=sid)
    ctx = bind({
        'thread': {'id': sid, 'hostId': 'local', 'cwd': root},
        'project': {'projectId': pid, 'hostId': 'local', 'path': root, 'rootPaths': [root], 'catalog_complete': True},
        'membership': {'id': sid, 'projectId': pid, 'hostId': 'local', 'cwd': root, 'history_complete': True},
        'native_ref': 'isolated-test', 'connection': 'not_connected', 'device_id': None,
        'device_ref': None, 'owners': [], 'registration_operator': None,
    })
    contexts[name + '_home'] = str(home)
    contexts[name + '_thread'] = ctx.thread_id
print(json.dumps(contexts))
'@
        $contexts = & (Get-TestPython) -I -B -c $code $TestBase $RuntimeProjectRoot | ConvertFrom-Json -AsHashtable
        if ($LASTEXITCODE -ne 0 -or $null -eq $contexts -or $contexts.Count -ne 14) { throw 'Isolated provider project bindings failed.' }
        $legacyHomes = @($TestHome) + @($contexts.Keys | Where-Object { $_ -like '*_home' } | ForEach-Object { $contexts[$_] } | Select-Object -Unique)
        if (-not [string]::IsNullOrWhiteSpace($OriginalLegacyHomes)) {
            $extraHomes = ConvertFrom-Json -InputObject $OriginalLegacyHomes -NoEnumerate
            if ($extraHomes -isnot [array]) { throw 'Provider legacy homes must be an isolated path list.' }
            foreach ($path in $extraHomes) {
                if (-not (Test-UnderProviderRoot $path $providerTestRoot)) { throw 'Provider legacy home escaped CUX_PROVIDER_TEST_ROOT.' }
                if (Test-Path -LiteralPath $path -PathType Container) { Assert-TestDirectory $path }
            }
            $legacyHomes += $extraHomes
        }
        $env:CUX_PROVIDER_LEGACY_HOMES = ConvertTo-Json -InputObject @($legacyHomes) -Compress
        $transition = & (Join-Path $RuntimeProjectRoot 'cux-v3\tools\provider-transition.ps1') -OldWritersStopped -OldVersionDisabled -LocalUnsynchronized -LegacyHomesComplete | ConvertFrom-Json
        if ($transition.status -ne 'confirmed') { throw 'Isolated Antigravity provider transition was not confirmed.' }
        $contexts['legacy_homes'] = $env:CUX_PROVIDER_LEGACY_HOMES
        $contexts | ConvertTo-Json -Compress
    }
    'Reset' {
        $machineRoot = Get-IsolatedMachineRoot $providerTestRoot $RuntimeProjectRoot $env:CODEX_HOME $TestHome $env:HOME $TestBase
        $providerStateRoot = Join-Path $machineRoot 'provider-scheduler'
        if (-not (Test-Path -LiteralPath $providerStateRoot -PathType Container)) { throw 'Antigravity scheduler test state is missing before reset.' }
        Assert-TestDirectory $providerStateRoot
        Import-Module (Join-Path $RuntimeProjectRoot 'cux-v3\tools\Cux.ProviderScheduler.psm1') -Force
        $status = Get-CuxProviderSchedulerStatus
        if (@($status.pools | Where-Object { $_.active -gt 0 -or $_.queued -gt 0 }).Count) { throw 'Antigravity scheduler test left a provider lease or queue.' }
        if (-not (Test-UnderProviderRoot $providerStateRoot $providerTestRoot)) { throw 'Provider scheduler cleanup path escaped CUX_PROVIDER_TEST_ROOT.' }
        Remove-Item -LiteralPath $providerStateRoot -Recurse -Force
        if (Test-Path -LiteralPath $providerStateRoot) { throw 'Antigravity scheduler test state cleanup failed.' }
        [ordered]@{ status = 'reset' } | ConvertTo-Json -Compress
    }
    'Scheduler' {
        $originalHome = $env:HOME
        $originalUserProfile = $env:USERPROFILE
        try {
            $env:HOME = $HomeRoot
            if ($IsWindows) { $env:USERPROFILE = $HomeRoot }
            if (-not (Test-UnderProviderRoot $TestBase $providerTestRoot) -or -not (Test-UnderProviderRoot $HomeRoot $providerTestRoot) -or -not (Test-UnderProviderRoot $TestHome $providerTestRoot) -or -not (Test-UnderProviderRoot $RuntimeProjectRoot $providerTestRoot)) {
                throw 'Provider scheduler regression test inputs escaped CUX_PROVIDER_TEST_ROOT.'
            }
            Assert-TestDirectory $TestBase
            Assert-TestDirectory $HomeRoot
            Assert-TestDirectory $TestHome
            Assert-TestDirectory $RuntimeProjectRoot
            $machineRoot = Get-IsolatedMachineRoot $providerTestRoot $RuntimeProjectRoot $env:CODEX_HOME $TestHome $HomeRoot $TestBase
            if (Test-Path -LiteralPath (Join-Path $machineRoot 'provider-scheduler')) { throw 'Provider scheduler regression requires a cold isolated root.' }
            $code = @'
import os, pathlib, shutil, subprocess, sys
helpers = pathlib.Path(sys.argv[1]).resolve()
test_root = pathlib.Path(sys.argv[2]).resolve()
home = pathlib.Path(sys.argv[3]).resolve()
os.environ.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(test_root), TEMP=str(test_root), TMP=str(test_root))
sys.path.insert(0, str(helpers / "tests"))
from test_cux_artifacts_migration import MigrationTests
a = b = None
try:
    a = MigrationTests(); a.setUp()
    b = MigrationTests(); b.setUp()
    assert a.ctx.host_id == b.ctx.host_id and a.ctx.project_id != b.ctx.project_id
    target = a.base / "codex"
    shutil.copytree(b.base / "codex" / "sessions", target / "sessions", dirs_exist_ok=True)
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), TMPDIR=str(test_root), TEMP=str(test_root), TMP=str(test_root),
               CODEX_HOME=str(target), CODEX_THREAD_ID=a.ctx.thread_id, CUX_PROVIDER_TEST_SECOND_THREAD_ID=b.ctx.thread_id)
    script = helpers / "tests" / "run-provider-scheduler-tests.ps1"
    result = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script)], env=env,
                            capture_output=True, text=True, timeout=110, check=False)
    if result.returncode:
        raise SystemExit(result.returncode)
    print(result.stdout.strip())
finally:
    if b: b.doCleanups()
    if a: a.doCleanups()
'@
            $output = & (Get-TestPython) -I -B -c $code $TestHelpersRoot $TestBase $HomeRoot
            if ($LASTEXITCODE -ne 0) { throw 'Provider scheduler regression process failed.' }
            $output
        } finally {
            $env:HOME = $originalHome
            $env:USERPROFILE = $originalUserProfile
        }
    }
    'Cleanup' {
        $testBaseFull = [IO.Path]::GetFullPath($TestBase)
        if (-not (Test-UnderProviderRoot $testBaseFull $providerTestRoot) -or
            ($testBaseFull.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar) -eq $providerTestRoot) {
            throw 'E2E cleanup path must be a child of CUX_PROVIDER_TEST_ROOT.'
        }
        Assert-TestDirectory $testBaseFull
        foreach ($entry in @(Get-ChildItem -LiteralPath $testBaseFull -Force -Recurse -ErrorAction Stop)) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'E2E cleanup tree contains a link.' }
        }
        Remove-Item -LiteralPath $testBaseFull -Recurse -Force
        if (Test-Path -LiteralPath $testBaseFull) { throw 'E2E test root cleanup failed.' }
        [ordered]@{ status = 'cleaned' } | ConvertTo-Json -Compress
    }
}
