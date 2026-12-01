# SS Tool launcher. Run on the PC being checked, in Windows PowerShell:
#   irm https://raw.githubusercontent.com/imafishtrue/wells-ss-tool/main/run.ps1 | iex
#
# It asks for consent, downloads SSTool.exe from this repository's release, refuses to run it unless its SHA-256
# matches the one below, starts it, and deletes it when the scan is finished. Nothing is installed.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $Version = 'v1.1.0'
    $Sha256  = '4FF279EC95EAF80C3883AF4FD0F3FF10229347D69928149EE9938430F46F414F'   # filled in by build.ps1
    $Url     = "https://github.com/imafishtrue/wells-ss-tool/releases/download/$Version/SSTool.exe"

    Write-Host ''
    Write-Host "  SS TOOL $Version" -ForegroundColor Cyan
    Write-Host '  Minecraft screenshare scan requested by server staff.'
    Write-Host ''
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Write-Host '  PowerShell is restricted on this PC. Download SSTool.exe from the GitHub releases page instead.' -ForegroundColor Yellow
        return
    }
    $build = [Environment]::OSVersion.Version.Build
    if ($env:OS -ne 'Windows_NT' -or $build -lt 10240 -or -not [Environment]::Is64BitOperatingSystem) {
        Write-Host '  SS Tool needs 64-bit Windows 10 or 11.' -ForegroundColor Yellow
        return
    }
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -and $build -lt 22000) {
        Write-Host '  On ARM PCs, SS Tool needs Windows 11.' -ForegroundColor Yellow
        return
    }
    Write-Host '  It READS: running programs, the running Minecraft (its memory, mods and DLLs), and signs of'
    Write-Host '  hiding evidence (Windows logs, Prefetch, deleted files, Recycle Bin, local network settings).'
    Write-Host '  Window titles or text that happen to be in Minecraft''s memory can appear in the report.'
    Write-Host '  It changes nothing and uploads nothing. The report goes to your clipboard, so read it before'
    Write-Host '  pasting it to staff. Windows will ask for administrator rights.'
    Write-Host ''
    if ((Read-Host '  Type YES to agree and start').Trim() -ne 'YES') { Write-Host '  Cancelled. Nothing was downloaded.'; return }

    $dir = Join-Path ([IO.Path]::GetTempPath()) ('SSTool_' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $exe = Join-Path $dir 'SSTool.exe'
    $run = $false
    try {
        [void][IO.Directory]::CreateDirectory($dir)
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Write-Host '  Downloading...'
        try { Invoke-WebRequest -Uri $Url -OutFile $exe -UseBasicParsing }
        catch { Write-Host "  Download failed: $($_.Exception.Message)" -ForegroundColor Red; return }
        $stream = [IO.File]::OpenRead($exe)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $got = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') } finally { $stream.Dispose(); $sha.Dispose() }
        if ($got -ne $Sha256) {
            Write-Host '  STOPPED: the downloaded file is not the expected one, so it was not run.' -ForegroundColor Red
            Write-Host "  expected $Sha256"
            Write-Host "  got      $got"
            return
        }
        Write-Host '  Verified. Starting: accept the Windows prompt, then wait for REPORT COPIED.' -ForegroundColor Green
        try { Start-Process -FilePath $exe -WorkingDirectory $dir; $run = $true }
        catch { Write-Host "  Could not start (blocked by Windows or antivirus?): $($_.Exception.Message)" -ForegroundColor Red; return }
        Write-Host '  Close the dial when it is done. This window then cleans up; do not close it before that.'
        Start-Sleep -Seconds 5
    } finally {
        # the exe stays locked while it runs, so it can only be deleted once the dial and the scan have both ended
        $until = (Get-Date).AddMinutes($(if ($run) { 30 } else { 0.2 }))
        while ([IO.File]::Exists($exe) -and (Get-Date) -lt $until) {
            try { [IO.File]::Delete($exe) } catch { Start-Sleep -Seconds 2 }
        }
        $left = @(if ([IO.Directory]::Exists($dir)) { [IO.Directory]::GetFiles($dir) })
        $reports = @($left | Where-Object { [IO.Path]::GetFileName($_) -like 'ss_report_*' })
        if ($reports) { Write-Host "  The clipboard was unavailable. Give staff this file: $($reports -join ', ')" -ForegroundColor Yellow }
        elseif ([IO.Directory]::Exists($dir)) { try { [IO.Directory]::Delete($dir, $true) } catch { Write-Host "  Left behind: $dir" } }
        if ($run -and -not [IO.File]::Exists($exe)) { Write-Host '  Finished. SS Tool was removed from this PC.' }
    }
}
