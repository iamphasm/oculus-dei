@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Oculus Dei

rem ============================================================================
rem  Oculus Dei - one-click start for Windows 10 / 11
rem  First start: offers to install Nmap and Rust, then builds the app (a few
rem  minutes). Every later start opens the app in a few seconds.
rem  Options:  --no-admin  skip the administrator prompt
rem            --no-run    prepare and build only, don't open the app
rem ============================================================================

set "NO_RUN="
set "NO_ADMIN="
for %%A in (%*) do (
    if /i "%%~A"=="--no-run" set "NO_RUN=1"
    if /i "%%~A"=="--no-admin" set "NO_ADMIN=1"
    if /i "%%~A"=="--elevated" set "NO_ADMIN=1"
)

rem ---- Ask once for administrator rights, so Nmap can use OS detection and UDP ----
if defined NO_ADMIN goto :admin_done
fltmc >nul 2>&1 && goto :admin_done
powershell -NoProfile -Command "try { Start-Process -FilePath '%~f0' -ArgumentList '--elevated %*' -Verb RunAs; exit 0 } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 exit /b 0
echo.
echo  Administrator rights declined: Oculus Dei still starts, but OS detection
echo  and UDP scans may be unavailable and Npcap may ask for permission.
:admin_done

echo.
if exist "%~dp0ascii.txt" (
    rem Printed through PowerShell as UTF-8, so it does not depend on the console code page
    powershell -NoProfile -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; [Console]::Out.WriteLine([IO.File]::ReadAllText('ascii.txt',[Text.Encoding]::UTF8))"
    echo    Network Assesment Tool
) else (
    echo  ==============================================
    echo   Oculus Dei - Network Assesment Tool
    echo  ==============================================
)
echo.

set "LOG=%~dp0setup-last.log"

rem ---- Nmap ----
if exist "C:\Program Files (x86)\Nmap\nmap.exe" set "PATH=%PATH%;C:\Program Files (x86)\Nmap"
if exist "C:\Program Files\Nmap\nmap.exe" set "PATH=%PATH%;C:\Program Files\Nmap"
where nmap >nul 2>&1 && (
    echo  [ok] Nmap is installed - skipping.
    goto :nmap_ok
)

echo  Nmap is not installed yet. Oculus Dei needs it to scan.
where winget >nul 2>&1 || goto :nmap_manual
choice /c YN /m "  Install Nmap now"
if errorlevel 2 goto :nmap_ok
winget install --id Insecure.Nmap -e --accept-package-agreements --accept-source-agreements
if exist "C:\Program Files (x86)\Nmap\nmap.exe" set "PATH=%PATH%;C:\Program Files (x86)\Nmap"
if exist "C:\Program Files\Nmap\nmap.exe" set "PATH=%PATH%;C:\Program Files\Nmap"
goto :nmap_ok

:nmap_manual
echo  Please install Nmap from nmap.org (it includes Npcap).
start "" https://nmap.org/download.html

:nmap_ok

rem ---- The program: a ready-made copy beside this file, or build it with Rust ----
set "EXE=%~dp0oculus-dei.exe"
if exist "%EXE%" (
    echo  [ok] Ready-made program found - skipping build.
    goto :run
)
set "EXE=%~dp0target\release\oculus-dei.exe"

set "INST=%USERPROFILE%\.oculus"
set "CARGO="
where cargo >nul 2>&1 && set "CARGO=cargo"
if not defined CARGO if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "CARGO=%USERPROFILE%\.cargo\bin\cargo.exe"
if defined CARGO (
    echo  [ok] Rust is installed - skipping.
    goto :build
)
if exist "%EXE%" goto :run

echo  Rust is needed once to build Oculus Dei.
where winget >nul 2>&1 || goto :rust_manual
choice /c YN /m "  Install Rust and the Microsoft C++ build tools now"
if errorlevel 2 goto :rust_manual
winget install --id Rustlang.Rustup -e --accept-package-agreements --accept-source-agreements
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-package-agreements --accept-source-agreements --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
echo.
echo  Done. Please double-click start_windows.bat once more.
pause
exit /b 0

:rust_manual
echo  Please install Rust from rustup.rs (with the "Desktop development with C++"
echo  build tools), then double-click start_windows.bat again.
start "" https://rustup.rs
pause
exit /b 1

:build
set "FIRST="
if not exist "%EXE%" set "FIRST=1"
if exist "%EXE%" (
    echo  Checking for changes - quick if nothing changed...
) else (
    echo  First start: building Oculus Dei, this takes a few minutes...
)
"%CARGO%" build --release > "%LOG%" 2>&1
if errorlevel 1 goto :build_failed
if defined FIRST goto :offer_install
if exist "%INST%\oculus-dei.exe" copy /y "%EXE%" "%INST%\oculus-dei.exe" >nul
goto :run

:build_failed
if exist "%EXE%" (
    echo  Updating failed - starting the previous build. Details: setup-last.log
    goto :run
)
echo  Setup failed. Please read the message in setup-last.log and start again.
pause
exit /b 1

:offer_install
if defined NO_RUN goto :run
echo.
echo  The build is ready in: %EXE%
choice /c YN /m "  Install it to %INST% and add Start menu and desktop shortcuts"
if errorlevel 2 goto :open_folder
if not exist "%INST%" mkdir "%INST%"
copy /y "%EXE%" "%INST%\oculus-dei.exe" >nul
if errorlevel 1 (
    echo  Could not copy to %INST% - starting from the build folder instead.
    goto :run
)
set "EXE=%INST%\oculus-dei.exe"
set "OD_EXE=%INST%\oculus-dei.exe"
powershell -NoProfile -Command "$s=New-Object -ComObject WScript.Shell; foreach($d in [Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('Programs')){ $l=$s.CreateShortcut((Join-Path $d 'Oculus Dei.lnk')); $l.TargetPath=$env:OD_EXE; $l.WorkingDirectory=Split-Path $env:OD_EXE; $l.IconLocation=$env:OD_EXE; $l.Save() }"
echo  Installed to %INST% - shortcuts added to the Start menu and desktop.
goto :run

:open_folder
echo  Opening the build folder...
explorer /select,"%EXE%"
exit /b 0

:run
if defined NO_RUN (
    echo  Ready: "%EXE%"
    exit /b 0
)
echo  Starting Oculus Dei...
start "" "%EXE%"
exit /b 0
