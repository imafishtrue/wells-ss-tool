# Builds dist\SSTool.exe (single file, no console window). Requires: python -m pip install pyinstaller
Set-Location $PSScriptRoot
python -m PyInstaller --onefile --noconsole --clean --name SSTool `
    --distpath dist --workpath "$env:TEMP\sst_build" --specpath "$env:TEMP\sst_build" ss_tool.py
if ($LASTEXITCODE -eq 0) { Get-Item dist\SSTool.exe | Select-Object Name, @{n='MB';e={[math]::Round($_.Length/1MB,1)}} }
