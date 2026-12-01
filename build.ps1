# Builds dist\SSTool.exe (single file, no console window) and pins its SHA-256 in run.ps1.
# Requires: python -m pip install pyinstaller
Set-Location -LiteralPath $PSScriptRoot
python -m PyInstaller --onefile --noconsole --clean --name SSTool `
    --distpath dist --workpath "$env:TEMP\sst_build" --specpath "$env:TEMP\sst_build" ss_tool.py
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
$hash = (Get-FileHash dist\SSTool.exe -Algorithm SHA256).Hash
$path = Join-Path $PSScriptRoot 'run.ps1'
$text = [IO.File]::ReadAllText($path)
[IO.File]::WriteAllText($path, ($text -replace "(?<=\`$Sha256\s+= ')[0-9A-Fa-f]{64}", $hash))
Get-Item dist\SSTool.exe | Select-Object Name, @{n='MB';e={[math]::Round($_.Length/1MB,1)}}
"SHA-256 $hash (pinned in run.ps1)"
