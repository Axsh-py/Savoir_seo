# Savoir SEO Installer for Windows
# PowerShell installation script

$ErrorActionPreference = "Stop"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "|   Savoir SEO - Installer             |" -ForegroundColor Cyan
Write-Host "|   SEO audit and fix for Claude Code  |" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Supported range. scripts/runtime.py (MIN_PYTHON, MAX_PYTHON) is the source
# of truth; tests/test_python_range.py keeps this copy in step.
$MinMinor = 11
$MaxMinor = 14
$script:SeenPython = @()

function Resolve-Python {
    # An override must be supported; it is never silently replaced.
    if ($env:SAVOIR_SEO_PYTHON) {
        return Test-PythonCandidate -Exe $env:SAVOIR_SEO_PYTHON -Args @()
    }

    # The default interpreter first, so an existing runtime keeps its Python.
    # 'py -3' means the newest installed, which can be one we do not support yet.
    $candidates = @(
        @{ Exe = 'py'; Args = @('-3') },
        @{ Exe = 'python3'; Args = @() },
        @{ Exe = 'python'; Args = @() }
    )
    for ($minor = $MaxMinor; $minor -ge $MinMinor; $minor--) {
        $candidates += @{ Exe = 'py'; Args = @("-3.$minor") }
        $candidates += @{ Exe = "python3.$minor"; Args = @() }
    }

    foreach ($candidate in $candidates) {
        $resolved = Test-PythonCandidate -Exe $candidate.Exe -Args $candidate.Args
        if ($null -ne $resolved) {
            return $resolved
        }
    }

    return $null
}

function Invoke-External {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$Args,
        [switch]$Quiet
    )

    $previousErrorActionPreference = $ErrorActionPreference
    $hasNativePreference = $null -ne (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue)
    if ($hasNativePreference) {
        $previousNativePreference = $PSNativeCommandUseErrorActionPreference
    }

    try {
        $ErrorActionPreference = 'Continue'
        if ($hasNativePreference) {
            $PSNativeCommandUseErrorActionPreference = $false
        }

        $output = & $Exe @Args 2>&1 | ForEach-Object { $_.ToString() }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
        if ($hasNativePreference) {
            $PSNativeCommandUseErrorActionPreference = $previousNativePreference
        }
    }

    if (-not $Quiet -and $null -ne $output -and $output.Count -gt 0) {
        $output | ForEach-Object { Write-Host $_ }
    }

    return @{ ExitCode = $exitCode; Output = $output }
}

function Test-PythonCandidate {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Args = @()
    )

    $pythonCmd = Get-Command -Name $Exe -ErrorAction SilentlyContinue
    if ($null -eq $pythonCmd) {
        return $null
    }

    $probeCode = "import sys; print(sys.executable); print(sys.version.split()[0]); raise SystemExit(0 if (3, $MinMinor) <= sys.version_info[:2] <= (3, $MaxMinor) else 1)"
    $probe = Invoke-External -Exe $Exe -Args @($Args + @('-c', $probeCode)) -Quiet
    $probeText = ($probe.Output -join "`n")

    if ($probeText -match 'Microsoft Store|WindowsApps|App execution alias|was not found') {
        return $null
    }

    if ($probe.ExitCode -ne 0) {
        if ($probe.ExitCode -eq 1 -and $probe.Output.Count -ge 2 -and "$($probe.Output[1])" -match '^\d+\.\d+') {
            $script:SeenPython += "$($probe.Output[1]) ($(@($Exe) + $Args -join ' '))"
        }
        return $null
    }

    return @{ Exe = $Exe; Args = $Args }
}

# Check prerequisites
$python = Resolve-Python
if ($null -eq $python) {
    $found = 'no Python'
    if ($script:SeenPython.Count -gt 0) { $found = $script:SeenPython -join ', ' }
    if ($env:SAVOIR_SEO_PYTHON) {
        Write-Host "[x] SAVOIR_SEO_PYTHON must be Python 3.$MinMinor to 3.$MaxMinor. Found: $found." -ForegroundColor Red
    } else {
        Write-Host "[x] Savoir SEO needs Python 3.$MinMinor to 3.$MaxMinor. Found: $found. Install Python 3.$MaxMinor from python.org or set SAVOIR_SEO_PYTHON." -ForegroundColor Red
    }
    exit 1
}

try {
    $pythonVersion = & $python.Exe @($python.Args + @('--version')) 2>&1
    Write-Host "[+] $pythonVersion detected" -ForegroundColor Green
} catch {
    Write-Host "[x] Python is installed but could not be executed." -ForegroundColor Red
    exit 1
}

# Set paths
$SkillDir = "$env:USERPROFILE\.claude\skills\seo"
$AgentDir = "$env:USERPROFILE\.claude\agents"
# Release source. Savoir SEO installs from, in order:
#   1. $env:SAVOIR_SEO_SOURCE: an unpacked package directory or a savoir-seo-<version>.zip
#   2. the package this script ships in (run .\install.ps1 from an unpacked package)
#   3. $env:SAVOIR_SEO_REPO, or repo_url in release.json: the configured Savoir release repository
# This default MUST be bumped on every release. CI guard
# (tests/test_manifest_consistency.py) enforces this matches plugin.json.
# Override: $env:SAVOIR_SEO_TAG = 'main'; .\install.ps1
$RepoTag = if ($env:SAVOIR_SEO_TAG) { $env:SAVOIR_SEO_TAG } else { 'v1.0.0' }
$RepoUrl = $env:SAVOIR_SEO_REPO
$ScriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $RepoUrl) {
    $releaseJson = Join-Path $ScriptRoot 'release.json'
    if (Test-Path $releaseJson) {
        try { $RepoUrl = (Get-Content -Raw $releaseJson | ConvertFrom-Json).repo_url } catch { $RepoUrl = $null }
    }
}

function Test-PackageRoot([string]$Path) {
    return ($Path -and (Test-Path (Join-Path $Path '.claude-plugin\plugin.json')) -and (Test-Path (Join-Path $Path 'skills\seo\SKILL.md')))
}

# Create directories
New-Item -ItemType Directory -Force -Path $SkillDir | Out-Null
New-Item -ItemType Directory -Force -Path $AgentDir | Out-Null

$TempDir = Join-Path $env:TEMP "savoir-seo-install"
if (Test-Path $TempDir) {
    Remove-Item -Recurse -Force $TempDir
}

$keepTemp = ($env:SAVOIR_SEO_KEEP_TEMP -eq '1')

try {
    if ($env:SAVOIR_SEO_SOURCE) {
        $source = $env:SAVOIR_SEO_SOURCE
        if ((Test-Path $source -PathType Leaf) -and $source.ToLower().EndsWith('.zip')) {
            Write-Host ">> Unpacking Savoir SEO package $source..." -ForegroundColor Yellow
            $unpack = Join-Path $env:TEMP "savoir-seo-unpack"
            if (Test-Path $unpack) { Remove-Item -Recurse -Force $unpack }
            Expand-Archive -Path $source -DestinationPath $unpack -Force
            $inner = Get-ChildItem -Directory $unpack | Where-Object { Test-PackageRoot $_.FullName } | Select-Object -First 1
            $resolvedSource = if (Test-PackageRoot $unpack) { $unpack } elseif ($inner) { $inner.FullName } else { $null }
        } else {
            $resolvedSource = (Resolve-Path $source -ErrorAction SilentlyContinue).Path
        }
        if (-not (Test-PackageRoot $resolvedSource)) {
            throw "SAVOIR_SEO_SOURCE does not point at a Savoir SEO package: $source"
        }
        Write-Host ">> Installing Savoir SEO from local package $resolvedSource" -ForegroundColor Yellow
        Copy-Item -Recurse -Force $resolvedSource $TempDir
    } elseif (Test-PackageRoot $ScriptRoot) {
        Write-Host ">> Installing Savoir SEO from this package ($ScriptRoot)" -ForegroundColor Yellow
        Copy-Item -Recurse -Force $ScriptRoot $TempDir
    } elseif ($RepoUrl) {
        try { git --version | Out-Null } catch { throw "Git is required to install from $RepoUrl." }
        Write-Host ">> Downloading Savoir SEO ($RepoTag) from $RepoUrl..." -ForegroundColor Yellow
        $clone = Invoke-External -Exe 'git' -Args @('clone','-c','core.autocrlf=false','--depth','1','--branch',$RepoTag,$RepoUrl,$TempDir) -Quiet
        if ($clone.ExitCode -ne 0) {
            throw "git clone failed. Output:`n$($clone.Output -join "`n")"
        }
    } else {
        throw "No Savoir SEO source. Run install.ps1 from an unpacked savoir-seo package, set SAVOIR_SEO_SOURCE to a package .zip or directory, or set SAVOIR_SEO_REPO to the Savoir release repository."
    }

    # Copy skill files
    Write-Host "=> Installing skill files..." -ForegroundColor Yellow
    $skillSource = Join-Path $TempDir 'skills\seo'
    if (-not (Test-Path $skillSource)) {
        throw "Could not find skill source folder in repo clone."
    }
    Copy-Item -Recurse -Force (Join-Path $skillSource '*') $SkillDir

    # Copy sub-skills
    $SkillsPath = "$TempDir\skills"
    if (Test-Path $SkillsPath) {
        Get-ChildItem -Directory $SkillsPath | ForEach-Object {
            $target = "$env:USERPROFILE\.claude\skills\$($_.Name)"
            New-Item -ItemType Directory -Force -Path $target | Out-Null
            Copy-Item -Recurse -Force "$($_.FullName)\*" $target
        }
    }

    # Copy schema templates
    $SchemaPath = "$TempDir\schema"
    if (Test-Path $SchemaPath) {
        $SkillSchema = "$SkillDir\schema"
        New-Item -ItemType Directory -Force -Path $SkillSchema | Out-Null
        Copy-Item -Recurse -Force "$SchemaPath\*" $SkillSchema
    }

    # Copy deterministic data files consumed by bundled scripts such as
    # seo_updates.py. Keep the repository-relative data\ layout intact.
    $DataPath = "$TempDir\data"
    if (Test-Path $DataPath) {
        $SkillData = "$SkillDir\data"
        New-Item -ItemType Directory -Force -Path $SkillData | Out-Null
        Copy-Item -Recurse -Force "$DataPath\*" $SkillData
    }

    # Copy reference docs
    $PdfPath = "$TempDir\pdf"
    if (Test-Path $PdfPath) {
        $SkillPdf = "$SkillDir\pdf"
        New-Item -ItemType Directory -Force -Path $SkillPdf | Out-Null
        Copy-Item -Recurse -Force "$PdfPath\*" $SkillPdf
    }

    # Copy agents
    Write-Host "=> Installing subagents..." -ForegroundColor Yellow
    $AgentsPath = Join-Path $TempDir 'agents'
    if (Test-Path $AgentsPath) {
        Copy-Item -Force (Join-Path $AgentsPath '*.md') $AgentDir -ErrorAction SilentlyContinue
    }

    # Copy shared scripts
    $ScriptsPath = "$TempDir\scripts"
    if (Test-Path $ScriptsPath) {
        $SkillScripts = "$SkillDir\scripts"
        New-Item -ItemType Directory -Force -Path $SkillScripts | Out-Null
        Copy-Item -Recurse -Force "$ScriptsPath\*" $SkillScripts
    }

    # Copy the stable launcher used by skill and agent instructions. It ships in
    # scripts/ (never a top-level bin/, which hosted marketplaces reject) and
    # resolves runtime.py as a sibling, so it lands beside the copied scripts.
    $LauncherSource = Join-Path $ScriptsPath 'savoir-seo'
    $SkillLauncherDir = Join-Path $SkillDir 'scripts'
    if (Test-Path $LauncherSource) {
        New-Item -ItemType Directory -Force -Path $SkillLauncherDir | Out-Null
        Copy-Item -Force $LauncherSource (Join-Path $SkillLauncherDir 'savoir-seo')
    }

    # Copy hooks
    Write-Host "  Note: hook enforcement requires plugin install; manual hook copy is best-effort." -ForegroundColor Yellow
    $HooksPath = "$TempDir\hooks"
    if (Test-Path $HooksPath) {
        $SkillHooks = "$SkillDir\hooks"
        New-Item -ItemType Directory -Force -Path $SkillHooks | Out-Null
        Copy-Item -Recurse -Force "$HooksPath\*" $SkillHooks
    }

    # Copy extensions (optional add-ons: dataforseo, banana)
    $ExtensionsPath = Join-Path $TempDir 'extensions'
    if (Test-Path $ExtensionsPath) {
        Write-Host "=> Installing extensions..." -ForegroundColor Yellow
        Get-ChildItem -Directory $ExtensionsPath | ForEach-Object {
            $extName = $_.Name
            $extDir = $_.FullName
            # Extension skills
            $extSkills = Join-Path $extDir 'skills'
            if (Test-Path $extSkills) {
                Get-ChildItem -Directory $extSkills | ForEach-Object {
                    $target = "$env:USERPROFILE\.claude\skills\$($_.Name)"
                    New-Item -ItemType Directory -Force -Path $target | Out-Null
                    Copy-Item -Recurse -Force "$($_.FullName)\*" $target
                }
            }
            # Extension agents
            $extAgents = Join-Path $extDir 'agents'
            if (Test-Path $extAgents) {
                Copy-Item -Force (Join-Path $extAgents '*.md') $AgentDir -ErrorAction SilentlyContinue
            }
            # Extension references
            $extRefs = Join-Path $extDir 'references'
            if (Test-Path $extRefs) {
                $refTarget = "$SkillDir\extensions\$extName\references"
                New-Item -ItemType Directory -Force -Path $refTarget | Out-Null
                Copy-Item -Recurse -Force "$extRefs\*" $refTarget
            }
            # Extension scripts
            $extScripts = Join-Path $extDir 'scripts'
            if (Test-Path $extScripts) {
                $scriptTarget = "$SkillDir\extensions\$extName\scripts"
                New-Item -ItemType Directory -Force -Path $scriptTarget | Out-Null
                Copy-Item -Recurse -Force "$extScripts\*" $scriptTarget
            }
        }
    }

    # Copy requirements.txt to skill dir for retry
    $reqFile = Join-Path $TempDir 'requirements.txt'
    $installedReqFile = Join-Path $SkillDir 'requirements.txt'
    if (Test-Path $reqFile) {
        Copy-Item -Force $reqFile $installedReqFile
    }
    $pluginManifest = Join-Path $TempDir '.claude-plugin\plugin.json'
    if (Test-Path $pluginManifest) {
        Copy-Item -Force $pluginManifest (Join-Path $SkillDir 'runtime-plugin.json')
    }

    # Manual installs have no ${CLAUDE_PLUGIN_ROOT}. Rewrite the canonical
    # launcher token in installed Markdown to the absolute installed path.
    # Claude Code's Bash tool expands $HOME on Windows as well as Unix. The
    # replacement consumes the plugin-root token, so a second pass is a no-op.
    $pluginRunner = '"${CLAUDE_PLUGIN_ROOT}/scripts/savoir-seo" run'
    $manualRunner = '"$HOME/.claude/skills/seo/scripts/savoir-seo" run'
    $installedDocs = @()
    Get-ChildItem -Path $SkillsPath -Directory | ForEach-Object {
        $sourceRoot = $_.FullName
        $targetRoot = "$env:USERPROFILE\.claude\skills\$($_.Name)"
        $installedDocs += Get-ChildItem -Path $sourceRoot -Recurse -File -Filter '*.md' | ForEach-Object {
            $relative = $_.FullName.Substring($sourceRoot.Length).TrimStart('\','/')
            Get-Item (Join-Path $targetRoot $relative) -ErrorAction SilentlyContinue
        }
    }
    Get-ChildItem -Path $ExtensionsPath -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $extName = $_.Name
        $extSkills = Join-Path $_.FullName 'skills'
        Get-ChildItem -Path $extSkills -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $sourceRoot = $_.FullName
            $targetRoot = "$env:USERPROFILE\.claude\skills\$($_.Name)"
            $installedDocs += Get-ChildItem -Path $sourceRoot -Recurse -File -Filter '*.md' | ForEach-Object {
                $relative = $_.FullName.Substring($sourceRoot.Length).TrimStart('\','/')
                Get-Item (Join-Path $targetRoot $relative) -ErrorAction SilentlyContinue
            }
        }
        $extRefs = Join-Path $_.FullName 'references'
        if (Test-Path $extRefs) {
            $targetRefs = Join-Path $SkillDir "extensions\$extName\references"
            $installedDocs += Get-ChildItem -Path $extRefs -Recurse -File -Filter '*.md' | ForEach-Object {
                $relative = $_.FullName.Substring($extRefs.Length).TrimStart('\','/')
                Get-Item (Join-Path $targetRefs $relative) -ErrorAction SilentlyContinue
            }
        }
    }
    $agentSources = @()
    $agentSources += Get-ChildItem -Path $AgentsPath -File -Filter '*.md' -ErrorAction SilentlyContinue
    $agentSources += Get-ChildItem -Path $ExtensionsPath -Recurse -File -Filter '*.md' -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq 'agents' }
    $installedDocs += $agentSources | ForEach-Object {
        Get-Item (Join-Path $AgentDir $_.Name) -ErrorAction SilentlyContinue
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $installedDocs | ForEach-Object {
        $text = [System.IO.File]::ReadAllText($_.FullName)
        $pluginSetup = '"${CLAUDE_PLUGIN_ROOT}/scripts/savoir-seo" setup'
        $pluginDoctor = '"${CLAUDE_PLUGIN_ROOT}/scripts/savoir-seo" doctor'
        $manualSetup = '"$HOME/.claude/skills/seo/scripts/savoir-seo" setup'
        $manualDoctor = '"$HOME/.claude/skills/seo/scripts/savoir-seo" doctor'
        $updated = $text.Replace($pluginRunner, $manualRunner)
        $updated = $updated.Replace($pluginSetup, $manualSetup)
        $updated = $updated.Replace($pluginDoctor, $manualDoctor)
        # Read-tool paths need the absolute skills directory, not a variable.
        $updated = $updated.Replace('${CLAUDE_PLUGIN_ROOT}/skills/', (($env:USERPROFILE -replace '\\', '/') + '/.claude/skills/'))
        if ($updated -ne $text) {
            [System.IO.File]::WriteAllText($_.FullName, $updated, $utf8NoBom)
        }
    }

    # Use the same standard-library runtime on Windows. It creates an isolated
    # .venv with Scripts\python.exe and installs Chromium through that interpreter.
    Write-Host "=> Creating isolated Python runtime..." -ForegroundColor Yellow
    $runtimeScript = Join-Path $SkillDir 'scripts\runtime.py'
    $runtime = Invoke-External -Exe $python.Exe -Args @($python.Args + @($runtimeScript,'setup'))
    if ($runtime.ExitCode -ne 0 -and $runtime.ExitCode -ne 10) {
        throw "Core Python runtime setup failed. Installation is incomplete."
    }
    if ($runtime.ExitCode -eq 10) {
        Write-Host "  [!] Core runtime installed, but Chromium setup is incomplete." -ForegroundColor Yellow
    }
} catch {
    Write-Host ""
    Write-Host "[x] Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($keepTemp -and (Test-Path $TempDir)) {
        Write-Host "Temp dir kept at: $TempDir" -ForegroundColor Yellow
    }
    throw
} finally {
    if (-not $keepTemp -and (Test-Path $TempDir)) {
        Remove-Item -Recurse -Force $TempDir
    }
    $unpackDir = Join-Path $env:TEMP 'savoir-seo-unpack'
    if (-not $keepTemp -and (Test-Path $unpackDir)) {
        Remove-Item -Recurse -Force $unpackDir
    }
}

Write-Host ""
Write-Host "[+] Savoir SEO installed successfully!" -ForegroundColor Green
Write-Host ""
Write-Host "Usage:" -ForegroundColor Cyan
Write-Host "  1. Start Claude Code:  claude"
Write-Host "  2. Run commands:       /seo audit https://example.com"
Write-Host ""
Write-Host "Python deps location: $installedReqFile" -ForegroundColor Gray
