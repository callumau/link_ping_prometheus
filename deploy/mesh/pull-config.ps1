#Requires -Version 5.1
<#
.SYNOPSIS
Pull the shared link_ping_prometheus targets.json from a git repo and
install it atomically, for the mesh deployment described in
docs/mesh-deployment.md.

.DESCRIPTION
The config repo holds topology only (site names and addresses) - NEVER the
HMAC secret or metrics credentials. Access is a read-only deploy key
pinned by a known_hosts file, so a compromise of this host cannot author
the fleet's topology.

Every parameter falls back to the matching LINK_PING_CONFIG_* environment
variable, which is what the Ansible pull block sets at machine scope for
the scheduled task:
  LINK_PING_CONFIG_REPO          SSH clone URL (git@github.com:org/mesh-config.git)
  LINK_PING_CONFIG_BRANCH        branch to track (default: main)
  LINK_PING_CONFIG_WORK          scratch checkout directory
  LINK_PING_CONFIG_DEST          directory holding the live targets.json
  LINK_PING_CONFIG_KEY           read-only deploy key
  LINK_PING_CONFIG_KNOWN_HOSTS   pinned known_hosts file
  LINK_PING_CONFIG_FILE          filename inside the repo (default: targets.json)

Exit status is non-zero on any failure, including a pulled file that does
not parse: the previous targets.json is left untouched in that case, and
the agent's own reload validation would keep the running set anyway.

The running agent never reads a half-written file: the new file is moved
over the live path inside the same directory, which is an atomic rename on
one volume.

A WINDOWS SERVICE HAS NO SIGHUP. The pulled file only takes effect because
the service runs with -targets-reload-interval; without that flag the pull
succeeds and the agent keeps probing the old topology until someone
restarts it. This script cannot detect that - it is a service flag.

The task must run as an account with write access to the destination
directory. The Ansible block schedules it as SYSTEM, which owns
C:\Program Files\LinkPing.

.EXAMPLE
.\pull-config.ps1 -Repo git@github.com:org/mesh-config.git `
  -Work C:\ProgramData\link_ping_prometheus\config-repo `
  -Dest 'C:\Program Files\LinkPing' `
  -Key C:\ProgramData\link_ping_prometheus\pull_config\deploy_key `
  -KnownHosts C:\ProgramData\link_ping_prometheus\pull_config\known_hosts
#>
[CmdletBinding()]
param(
    [string]$Repo = $env:LINK_PING_CONFIG_REPO,
    [string]$Branch = $(if ($env:LINK_PING_CONFIG_BRANCH) { $env:LINK_PING_CONFIG_BRANCH } else { 'main' }),
    [string]$Work = $(if ($env:LINK_PING_CONFIG_WORK) { $env:LINK_PING_CONFIG_WORK } else { 'C:\ProgramData\link_ping_prometheus\config-repo' }),
    [string]$Dest = $env:LINK_PING_CONFIG_DEST,
    [string]$Key = $env:LINK_PING_CONFIG_KEY,
    [string]$KnownHosts = $env:LINK_PING_CONFIG_KNOWN_HOSTS,
    [string]$File = $(if ($env:LINK_PING_CONFIG_FILE) { $env:LINK_PING_CONFIG_FILE } else { 'targets.json' })
)

Set-StrictMode -Version Latest
# Load Microsoft.PowerShell.Security before switching ErrorActionPreference to
# Stop: Windows PowerShell 5.1 implicit module auto-loading can fail with
# CouldNotAutoloadMatchingModule under Stop.
Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Stop'

function Get-PathAcl {
    param([string]$LiteralPath)
    if (Get-Command Get-Acl -ErrorAction SilentlyContinue) {
        return Get-Acl -LiteralPath $LiteralPath
    }
    if (Test-Path -LiteralPath $LiteralPath -PathType Container) {
        return [System.IO.Directory]::GetAccessControl($LiteralPath)
    }
    return [System.IO.File]::GetAccessControl($LiteralPath)
}

$tag = 'link_ping_pull_config'

function Write-PullLog {
    param([string]$Message)
    # stderr is captured by the Task Scheduler / WinRM transcript, and the
    # Windows event log gets the same line, so an unattended failure leaves
    # a trace. Never logs the key or its contents - only paths.
    Write-Host "${tag}: $Message"
    try { Write-EventLog -LogName Application -Source 'link_ping_prometheus' -EventId 4001 -EntryType Information -Message $Message -ErrorAction Stop } catch { }
}

function Fail {
    param([string]$Message)
    Write-Host "${tag}: ERROR: $Message" -ForegroundColor Red
    try { Write-EventLog -LogName Application -Source 'link_ping_prometheus' -EventId 4002 -EntryType Error -Message $Message -ErrorAction Stop } catch { }
    exit 1
}

if ([string]::IsNullOrEmpty($Repo)) { Fail 'no repository: pass -Repo or set LINK_PING_CONFIG_REPO' }
if ([string]::IsNullOrEmpty($Dest)) { Fail 'no destination: pass -Dest or set LINK_PING_CONFIG_DEST' }
if ([string]::IsNullOrEmpty($Key)) { Fail 'no deploy key: pass -Key or set LINK_PING_CONFIG_KEY' }
if ([string]::IsNullOrEmpty($KnownHosts)) { Fail 'no known_hosts: pass -KnownHosts or set LINK_PING_CONFIG_KNOWN_HOSTS' }

if ($Repo.StartsWith('-') -or $Branch.StartsWith('-')) {
    Fail 'repository and branch must not start with -'
}
if ([string]::IsNullOrWhiteSpace($File) -or [System.IO.Path]::IsPathRooted($File) -or $File.StartsWith('-') -or $File -match '(^|[\\/])\.\.([\\/]|$)' -or $File.Contains(':')) {
    Fail "unsafe config filename: '$File'"
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail 'git is not installed or not on PATH' }

# Serialise runs: a slow clone must not race the next scheduled tick.
# Global\ so the name is machine-wide; a zero-timeout wait means an
# overlapping run skips this tick instead of queueing.
$mutex = New-Object System.Threading.Mutex($false, 'Global\LinkPingConfigPull')
try {
    if (-not $mutex.WaitOne(0)) {
        Write-PullLog 'another run holds the pull mutex; skipping this tick'
        exit 0
    }
} catch {
    Fail "cannot acquire the pull mutex: $($_.Exception.Message)"
}

$noHooks = $null
try {
    if (-not (Test-Path -LiteralPath $Key -PathType Leaf)) { Fail "deploy key not found: $Key" }

    # Well-known SIDs, not localized account names: IdentityReference.Value
    # returns the display name ("VORDEFINIERT\Benutzer" on a German host), so
    # a name list silently matches nothing there. SIDs are language-neutral,
    # the same reason the plays' icacls calls use *S-1-5-...
    $broadSids = @(
        'S-1-1-0',      # Everyone
        'S-1-5-32-545', # BUILTIN\Users
        'S-1-5-11',     # Authenticated Users
        'S-1-5-32-546', # Guests
        'S-1-5-7'       # ANONYMOUS LOGON
    )
    $wide = @((Get-PathAcl -LiteralPath $Key).Access | Where-Object {
            if ($_.AccessControlType -ne 'Allow') { return $false }
            try {
                $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            } catch {
                return $false
            }
            return $broadSids -contains $sid
        })
    if ($wide.Count -gt 0) {
        Fail "$Key is readable by a broad local principal: the deploy key must be restricted (icacls /inheritance:r /grant SYSTEM:F Administrators:F)"
    }

    if (-not (Test-Path -LiteralPath $KnownHosts -PathType Leaf)) { Fail "known_hosts not found: $KnownHosts" }

    # StrictHostKeyChecking=yes with an explicit UserKnownHostsFile: an
    # unknown host key is refused instead of being learned on first use, so
    # a rogue server cannot collect the key's authentication.
    # IdentitiesOnly stops ssh from offering any other key the host
    # happens to have. BatchMode keeps an unattended run from blocking on a
    # prompt. Passed per-invocation (-c) so nothing depends on the host's
    # global git config.
    if ($Key -match '["$`]' -or $KnownHosts -match '["$`]') {
        Fail "key and known_hosts paths must not contain quotes or shell-expansion characters"
    }
    $sshCommand = 'ssh -i "{0}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="{1}" -o BatchMode=yes' -f $Key, $KnownHosts

    # Repository-local configuration is executable content: core.fsmonitor is
    # spawned as a command on fetch/reset and core.hooksPath selects hooks
    # that run in the same commands (measured on git 2.56: both fire even on
    # a no-op or failed fetch). This task runs as SYSTEM, so a writable
    # .git/config would be a SYSTEM code-execution primitive. The DIRECTORY
    # OWNERSHIP enforced by the play is the primary control; these -c
    # overrides are defence in depth for checkouts that predate it.
    #
    # Pre-create an empty directory with an unpredictable GUID name and lock its
    # DACL to SYSTEM + Administrators BEFORE invoking git, then remove it in the
    # finally block. Prefer the parent of $Work when it is already hardened to
    # SYSTEM/Administrators (zero race window in shared temp); otherwise fall
    # back to GetTempPath(), apply the SYSTEM+Administrators DACL, and verify
    # AFTER Set-Acl that the directory is not a reparse point, is owned by
    # SYSTEM/Administrators, and is strictly empty so no file planted during a
    # pre-ACL race can ever execute as a git hook.
    $allowedOwners = @('S-1-5-18', 'S-1-5-32-544') # SYSTEM, Administrators
    $hooksParent = [System.IO.Path]::GetTempPath()
    $workParent = Split-Path -Parent $Work
    if ($workParent -and (Test-Path -LiteralPath $workParent -PathType Container)) {
        $wpItem = Get-Item -LiteralPath $workParent -Force
        if (-not ($wpItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            try {
                $wpAcl = Get-PathAcl -LiteralPath $workParent
                $wpOwner = (New-Object System.Security.Principal.NTAccount($wpAcl.Owner)).Translate(
                    [System.Security.Principal.SecurityIdentifier]).Value
                $wpWide = @($wpAcl.Access | Where-Object {
                        if ($_.AccessControlType -ne 'Allow') { return $false }
                        try {
                            $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                        } catch {
                            return $false
                        }
                        return $broadSids -contains $sid
                    })
                if (($allowedOwners -contains $wpOwner) -and ($wpWide.Count -eq 0)) {
                    $hooksParent = $workParent
                }
            } catch {
                # Fall back to temp with strict post-ACL checks below.
            }
        }
    }
    $noHooks = Join-Path $hooksParent ('link_ping_no_hooks_' + [guid]::NewGuid().ToString('N'))
    $nhSec = New-Object System.Security.AccessControl.DirectorySecurity
    $nhSec.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    if ([System.IO.Directory].GetMethod('CreateDirectory', [type[]]@([string], [System.Security.AccessControl.DirectorySecurity]))) {
        [void][System.IO.Directory]::CreateDirectory($noHooks, $nhSec)
    } else {
        New-Item -ItemType Directory -Path $noHooks -Force | Out-Null
    }
    $nhItem = Get-Item -LiteralPath $noHooks -Force
    if ($nhItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Fail "$noHooks is a reparse point; refusing to use as hooksPath"
    }
    $nhAcl = Get-PathAcl -LiteralPath $noHooks
    $nhAcl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    Set-Acl -LiteralPath $noHooks -AclObject $nhAcl
    # Post-ACL checks: once Set-Acl completes, non-admins can no longer create
    # or modify entries in $noHooks, so verifying non-reparse + owner + empty
    # closes any window between creation and Set-Acl.
    $nhItemAfter = Get-Item -LiteralPath $noHooks -Force
    if ($nhItemAfter.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Fail "$noHooks became a reparse point; refusing to use as hooksPath"
    }
    $nhOwner = $null
    try {
        $nhOwner = (New-Object System.Security.Principal.NTAccount(
                (Get-PathAcl -LiteralPath $noHooks).Owner)).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        Fail "cannot resolve the owner of $noHooks; refusing to use as hooksPath"
    }
    if ($allowedOwners -notcontains $nhOwner) {
        Fail "$noHooks is owned by $nhOwner, not SYSTEM or Administrators; refusing to use as hooksPath"
    }
    if (@(Get-ChildItem -LiteralPath $noHooks -Force).Count -ne 0) {
        Fail "$noHooks is not empty after locking ACL; refusing to use as hooksPath"
    }
    $gitHardening = @('-c', 'core.fsmonitor=false', '-c', "core.hooksPath=$noHooks")

    if (Test-Path -LiteralPath (Join-Path $Work '.git')) {
        # Refuse a checkout this task does not own: with a foreign owner the
        # whole .git (config, hooks) is writable by that account. Git's
        # safe.directory refusal would also abort the fetch, but failing here
        # says why instead of surfacing "dubious ownership".
        foreach ($p in @($Work, (Join-Path $Work '.git'))) {
            $ownerSid = $null
            try {
                $ownerSid = (New-Object System.Security.Principal.NTAccount(
                        (Get-PathAcl -LiteralPath $p).Owner)).Translate(
                    [System.Security.Principal.SecurityIdentifier]).Value
            } catch {
                Fail "cannot resolve the owner of $p; refusing an unverified checkout"
            }
            if ($allowedOwners -notcontains $ownerSid) {
                Fail "$p is owned by $ownerSid, not SYSTEM or Administrators: a non-administrative owner can rewrite .git/config and .git/hooks (which run as SYSTEM). Delete the checkout and re-run."
            }
        }

        # The checkout must still point at the configured repository; a
        # swapped remote would install a different topology.
        $recorded = (& git -C $Work config --get remote.origin.url) | Out-String
        $recorded = $recorded.Trim()
        if ($LASTEXITCODE -ne 0 -or $recorded -ne $Repo) {
            Fail "$Work fetches $recorded, not $Repo; move it aside and re-run"
        }

        Write-PullLog "fetching $Repo ($Branch)"
        & git @gitHardening -c "core.sshCommand=$sshCommand" -C $Work fetch --depth 1 origin -- $Branch
        if ($LASTEXITCODE -ne 0) { Fail "git fetch failed (exit $LASTEXITCODE)" }
        & git @gitHardening -C $Work reset --hard "origin/$Branch"
        if ($LASTEXITCODE -ne 0) { Fail "git reset failed (exit $LASTEXITCODE)" }
    } elseif (Test-Path -LiteralPath $Work) {
        Fail "$Work exists but is not a git checkout; move it aside and re-run"
    } else {
        Write-PullLog "cloning $Repo ($Branch) into $Work"
        $parent = Split-Path -Parent $Work
        if ($parent) {
            if (Test-Path -LiteralPath $parent) {
                $pit = Get-Item -LiteralPath $parent -Force
                if ($pit.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    Fail "$parent is a reparse point; refusing to clone into it"
                }
            } else {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
        }
        if (Test-Path -LiteralPath $Work) {
            $wit = Get-Item -LiteralPath $Work -Force
            if ($wit.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                Fail "$Work is a reparse point; refusing to clone into it"
            }
        }
        & git @gitHardening -c "core.sshCommand=$sshCommand" clone --depth 1 --branch $Branch -- $Repo $Work
        if ($LASTEXITCODE -ne 0) { Fail "git clone failed (exit $LASTEXITCODE)" }
    }

    $src = Join-Path $Work $File
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { Fail "$File not found in the repository (looked at $src)" }

    # Validate BEFORE touching the live file, so a truncated pull (or a bad
    # branch) leaves the current topology running. Note: Windows PowerShell 5.1
    # ConvertFrom-Json unrolls a 1-element JSON array into a scalar object, so
    # verify top-level array syntax on the raw JSON text after ConvertFrom-Json
    # confirms syntactic validity.
    try {
        $rawSrc = Get-Content -LiteralPath $src -Raw
        if ([string]::IsNullOrWhiteSpace($rawSrc)) { throw "empty JSON" }
        $null = $rawSrc | ConvertFrom-Json
    } catch {
        Fail "$src is not valid JSON; keeping the previous $File"
    }
    if (-not $rawSrc.TrimStart().StartsWith('[')) {
        Fail "$src is not a JSON array of targets; keeping the previous $File"
    }

    if (-not (Test-Path -LiteralPath $Dest)) {
        New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    }
    $destItem = Get-Item -LiteralPath $Dest -Force
    if ($destItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Fail "$Dest is a reparse point; refusing to install into it"
    }

    # Install atomically: same directory, unpredictable GUID temp name, then
    # Move-Item -Force (rename on one volume).
    $tmp = Join-Path $Dest ('.' + $File + '.tmp.' + [guid]::NewGuid().ToString('N'))
    $live = Join-Path $Dest $File
    if (Test-Path -LiteralPath $live) {
        $liveItem = Get-Item -LiteralPath $live -Force
        if ($liveItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Fail "$live is a reparse point; refusing to overwrite it"
        }
    }
    Copy-Item -LiteralPath $src -Destination $tmp -Force
    if (Test-Path -LiteralPath $live) {
        $liveRaw = Get-Content -LiteralPath $live -Raw
        $tmpRaw = Get-Content -LiteralPath $tmp -Raw
        if ($null -ne $liveRaw -and $liveRaw -ceq $tmpRaw) {
            Remove-Item -LiteralPath $tmp -Force
            Write-PullLog "$File unchanged"
            exit 0
        }
    }
    Move-Item -LiteralPath $tmp -Destination $live -Force
    Write-PullLog "installed $live from $Repo@$Branch"

    # The agent picks the new file up on its -targets-reload-interval (a
    # Windows service has no SIGHUP). A parse or validation failure inside
    # the agent keeps the previous set running.
    exit 0
} finally {
    if ($noHooks -and (Test-Path -LiteralPath $noHooks)) {
        try { Remove-Item -LiteralPath $noHooks -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }
    if ($mutex) {
        try { $mutex.ReleaseMutex() } catch { }
        $mutex.Dispose()
    }
}
