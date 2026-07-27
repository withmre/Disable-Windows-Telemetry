@echo off
REM ============================================================================
REM  privacy.bat  -  Double-clickable launcher for Disable-WinTelemetry.ps1
REM
REM  Friendly launcher for the Windows 11 telemetry-disabling PowerShell script.
REM  Handles automatic admin elevation and the choice menu.
REM
REM  Place privacy.bat AND Disable-WinTelemetry.ps1 in the same folder.
REM
REM  Author signature (SHA-256 of "wmre"):
REM  09be9ec90ef4ad28a0442e824e4a4b03dec52017a71b28454cf192b7197883c9
REM  Made by wmre.
REM ============================================================================
chcp 65001 >nul
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "PS1=%~dp0Disable-WinTelemetry.ps1"

REM --- Check that the PowerShell script is present ----------------------------
if not exist "%PS1%" (
    echo [ERROR] Disable-WinTelemetry.ps1 not found next to this .bat.
    echo         Place both files in the same folder.
    pause
    exit /b 1
)

:menu
cls
echo ============================================================================
echo   WINDOWS 11 PRIVACY  -  Disable telemetry
echo ============================================================================
echo.
echo   1 - Disable telemetry        (recommended: preview + confirmation)
echo   2 - Full mode + Tier 3       (aggressive: dmwappush, WER, AutoLogger)
echo   3 - Restore previous state   (rollback)
echo   4 - Preview only             (read-only, changes nothing)
echo   5 - Audit: analyze my machine (what Microsoft can see + risks)
echo   6 - Quit
echo.
set /p "choix=Your choice (1-6): "

REM Anti-loop guard: if stdin is closed (set /p reads nothing), exit cleanly
REM instead of looping forever on the menu.
if not defined choix (
    echo No input detected - closing
    exit /b 0
)

if "%choix%"=="1" goto disable
if "%choix%"=="2" goto disable_aggressive
if "%choix%"=="3" goto restore
if "%choix%"=="4" goto preview
if "%choix%"=="5" goto audit
if "%choix%"=="6" exit /b 0
goto menu

REM ============================================================================
REM  Elevation helper: relaunch this .bat as admin if needed.
REM  %1 = action label, %2 = "PRESERVE" if already in an elevated window.
REM ============================================================================
:check_admin
REM "PRESERVE" as 2nd arg = we are already past elevation, do not re-elevate.
if /i "%~2"=="PRESERVE" exit /b 0
net session >nul 2>&1
if %errorlevel%==0 exit /b 0
echo.
echo Administrator rights required. The UAC prompt will open...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%1','PRESERVE' -Verb RunAs"
exit /b %errorlevel%

REM --- Option 1 : DISABLE (preview + confirmation) ----------------------------
:disable
call :check_admin DISABLE
if %errorlevel%==0 (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
) else (
    echo Elevation cancelled or failed.
)
goto fin

REM --- Option 2 : DISABLE + Tier 3 (-Aggressive) -----------------------------
:disable_aggressive
call :check_admin AGGRESSIVE
if %errorlevel%==0 (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Apply -Aggressive
) else (
    echo Elevation cancelled or failed.
)
goto fin

REM --- Option 3 : RESTORE -----------------------------------------------------
:restore
call :check_admin RESTORE
if %errorlevel%==0 (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Restore
) else (
    echo Elevation cancelled or failed.
)
goto fin

REM --- Option 4 : PREVIEW (read-only) ----------------------------------------
:preview
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Preview
goto fin

REM --- Option 5 : AUDIT (read-only) ------------------------------------------
:audit
REM Read-only: no admin elevation needed.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Audit
goto fin

:fin
echo.
echo ============================================================================
pause
goto menu
