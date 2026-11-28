@echo off
rem KBSE public build script. Sources live in src\ next to this file.
rem   build_kbse.bat            - build all active kb.exe plugins (no args or "all")
rem   build_kbse.bat uiframework - build a single target
rem   build_kbse.bat kbee_bigtbl - editor (editor.exe) plugins are named explicitly
setlocal
set TARGET=%~n1
set GAME_DIR=D:\Kings Bounty Crossworlds
set PLUGIN_DIR=%GAME_DIR%\kbse\plugins
set KBEE_PLUGIN_DIR=%GAME_DIR%\kbee\plugins
set SRC_DIR=%~dp0src

pushd "%SRC_DIR%" || (echo ERROR: src\ directory not found & exit /b 1)

if exist "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" (
    call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat"
) else (
    echo WARNING: VS2022 BuildTools vcvars32.bat not found; assuming cl.exe is on PATH
)

if "%TARGET%"=="" goto all
if /i "%TARGET%"==":all" goto all
if /i "%TARGET%"=="all" goto all

if /i "%TARGET%"=="kbse_core"   call :build_core     & goto end
if /i "%TARGET%"=="kbse"        call :build_core     & goto end
if /i "%TARGET%"=="version"     call :build_version  & goto end
if /i "%TARGET%"=="version.dll" call :build_version  & goto end
if /i "%TARGET%"=="moremoney"   call :build_moremoney & goto end
if /i "%TARGET%"=="battlespeed" call :build_battlespeed & goto end
if /i "%TARGET%"=="kbse_crashlog" call :build_crashlog & goto end
if /i "%TARGET%"=="kbee_crashlog" call :build_kbee_crashlog & goto end
if /i "%TARGET%"=="kbse_dump"   call :build_dump     & goto end
if /i "%TARGET%"=="autohp"      call :build_autohp   & goto end
if /i "%TARGET%"=="uiframework" call :build_uiframework & goto end
if /i "%TARGET%"=="battleuichange" call :build_battleuichange & goto end
if /i "%TARGET%"=="bigtbl"      call :build_bigtbl   & goto end
if /i "%TARGET%"=="kbse_bigtbl" call :build_bigtbl   & goto end
if /i "%TARGET%"=="modelformframework" call :build_modelformframework & goto end
if /i "%TARGET%"=="reserveutil" call :build_reserveutil & goto end
if /i "%TARGET%"=="buttonframework" call :build_buttonframework & goto end
if /i "%TARGET%"=="kbse_iocache" call :build_iocache & goto end
if /i "%TARGET%"=="kbee_iocache" call :build_kbee_iocache & goto end
if /i "%TARGET%"=="kbee_hashtable_obs" call :build_kbee_hashtable_obs & goto end
if /i "%TARGET%"=="kbee_bigtbl" call :build_kbee_bigtbl & goto end
if /i "%TARGET%"=="kbse_saveguard" call :build_saveguard & goto end

echo Unknown target: %TARGET%
echo Available: kbse_core, version, moremoney, battlespeed, kbse_crashlog, kbse_dump, autohp, uiframework, battleuichange, kbse_bigtbl, modelformframework, reserveutil, buttonframework, kbse_iocache, kbse_saveguard, kbee_crashlog, kbee_iocache, kbee_hashtable_obs, kbee_bigtbl
exit /b 1

:all
call :build_core
call :build_version
call :build_moremoney
call :build_battlespeed
call :build_crashlog
call :build_dump
call :build_uiframework
call :build_battleuichange
call :build_bigtbl
call :build_autohp
call :build_modelformframework
call :build_reserveutil
call :build_buttonframework
call :build_iocache
call :build_saveguard
goto end

:build_core
echo === Compiling kbse_core.cpp (kbse.dll) ===
call :compute_fp
cl /nologo /source-charset:utf-8 /O2 /MT /GS- /DKBSE_BUILD_ID=\"%KBSE_FP%\" /c /Fokbse_core.obj kbse_core.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbse.dll /MAP kbse_core.obj user32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbse.dll
copy /y kbse.dll "%GAME_DIR%" >nul || exit /b 1
echo Deployed kbse.dll to game root
goto :EOF

:build_version
echo === Compiling kbse_core.cpp (version.dll proxy) ===
call :compute_fp
cl /nologo /source-charset:utf-8 /O2 /MT /GS- /DKBSE_BUILD_ID=\"%KBSE_FP%\" /c /Fokbse_core.obj kbse_core.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:version.dll /DEF:kbse_core.def /MAP:version.map kbse_core.obj user32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: version.dll
copy /y version.dll "%GAME_DIR%" >nul || exit /b 1
echo Deployed version.dll proxy to game root
goto :EOF

:build_moremoney
echo === Compiling moremoney.dll ===
cl /nologo /O2 /MT /GS- /c /Fomoremoney.obj moremoney.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:moremoney.dll moremoney.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: moremoney.dll
copy /y moremoney.dll "%PLUGIN_DIR%" >nul || exit /b 1
goto :EOF

:build_battlespeed
echo === Compiling battlespeed.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fobattlespeed.obj battlespeed.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:battlespeed.dll battlespeed.obj winmm.lib user32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: battlespeed.dll
copy /y battlespeed.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "battlespeed.ini" copy /y battlespeed.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:build_crashlog
echo === Compiling kbse_crashlog.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbse_crashlog.obj kbse_crashlog.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbse_crashlog.dll kbse_crashlog.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbse_crashlog.dll
copy /y kbse_crashlog.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "kbse_crashlog.ini" copy /y kbse_crashlog.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:build_kbee_crashlog
echo === Compiling kbee_crashlog.dll ===
if not exist "%KBEE_PLUGIN_DIR%" mkdir "%KBEE_PLUGIN_DIR%"
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbee_crashlog.obj kbee_crashlog.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbee_crashlog.dll kbee_crashlog.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbee_crashlog.dll
copy /y kbee_crashlog.dll "%KBEE_PLUGIN_DIR%" >nul || exit /b 1
if exist "kbee_crashlog.ini" copy /y kbee_crashlog.ini "%KBEE_PLUGIN_DIR%\" >nul
goto :EOF

:build_dump
echo === Compiling kbse_dump.dll ===
cl /nologo /O2 /MT /GS- /c /Fokbse_dump.obj kbse_dump.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbse_dump.dll kbse_dump.obj d3d9.lib user32.lib gdi32.lib ws2_32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbse_dump.dll
copy /y kbse_dump.dll "%PLUGIN_DIR%" >nul || exit /b 1
goto :EOF

:build_autohp
echo === Compiling autohp.dll ===
cl /nologo /O2 /MT /GS- /c /Foautohp.obj autohp.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:autohp.dll autohp.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: autohp.dll
copy /y autohp.dll "%PLUGIN_DIR%" >nul || exit /b 1
goto :EOF

:build_uiframework
echo === Compiling uiframework.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fouiframework.obj uiframework.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:uiframework.dll uiframework.obj d3d9.lib user32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: uiframework.dll
copy /y uiframework.dll "%PLUGIN_DIR%" >nul || exit /b 1
if not exist "%PLUGIN_DIR%\uiframework" mkdir "%PLUGIN_DIR%\uiframework"
if exist "uiframework\uiframeworkhandler.txt" copy /y "uiframework\uiframeworkhandler.txt" "%PLUGIN_DIR%\uiframework\" >nul
goto :EOF

:build_battleuichange
echo === Compiling battleuichange.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fobattleuichange.obj battleuichange.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:battleuichange.dll battleuichange.obj user32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: battleuichange.dll
copy /y battleuichange.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "battleuichange.ini" copy /y battleuichange.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:build_bigtbl
echo === Compiling kbse_bigtbl.dll ===
cl /nologo /O2 /MT /GS- /c /Fokbse_bigtbl.obj kbse_bigtbl.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbse_bigtbl.dll kbse_bigtbl.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbse_bigtbl.dll
copy /y kbse_bigtbl.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "kbse_bigtbl.ini" copy /y kbse_bigtbl.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:build_modelformframework
echo === Compiling modelformframework.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fomodelformframework.obj modelformframework.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:modelformframework.dll modelformframework.obj user32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: modelformframework.dll
copy /y modelformframework.dll "%PLUGIN_DIR%" >nul || exit /b 1
goto :EOF

:build_reserveutil
echo === Compiling reserveutil.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Foreserveutil.obj reserveutil.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:reserveutil.dll reserveutil.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: reserveutil.dll
copy /y reserveutil.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "reserveutil.ini" copy /y reserveutil.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:build_buttonframework
echo === Compiling buttonframework.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fobuttonframework.obj buttonframework.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:buttonframework.dll buttonframework.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: buttonframework.dll
copy /y buttonframework.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "buttonframework.ini" copy /y buttonframework.ini "%PLUGIN_DIR%\" >nul
if exist "buttonframework\buttons.txt" (
    if not exist "%PLUGIN_DIR%\buttonframework" mkdir "%PLUGIN_DIR%\buttonframework"
    copy /y "buttonframework\buttons.txt" "%PLUGIN_DIR%\buttonframework\" >nul
)
goto :EOF

:build_iocache
echo === Compiling kbse_iocache.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbse_iocache.obj kbse_iocache.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbse_iocache.dll kbse_iocache.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbse_iocache.dll
copy /y kbse_iocache.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "kbse_iocache.ini" copy /y kbse_iocache.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:build_kbee_iocache
echo === Compiling kbee_iocache.dll ===
if not exist "%KBEE_PLUGIN_DIR%" mkdir "%KBEE_PLUGIN_DIR%"
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbee_iocache.obj kbee_iocache.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbee_iocache.dll kbee_iocache.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbee_iocache.dll
copy /y kbee_iocache.dll "%KBEE_PLUGIN_DIR%" >nul || exit /b 1
if exist "kbee_iocache.ini" copy /y kbee_iocache.ini "%KBEE_PLUGIN_DIR%\" >nul
goto :EOF

:build_kbee_hashtable_obs
echo === Compiling kbee_hashtable_obs.dll ===
if not exist "%KBEE_PLUGIN_DIR%" mkdir "%KBEE_PLUGIN_DIR%"
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbee_hashtable_obs.obj kbee_hashtable_obs.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbee_hashtable_obs.dll kbee_hashtable_obs.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbee_hashtable_obs.dll
copy /y kbee_hashtable_obs.dll "%KBEE_PLUGIN_DIR%" >nul || exit /b 1
goto :EOF

:build_kbee_bigtbl
echo === Compiling kbee_bigtbl.dll ===
if not exist "%KBEE_PLUGIN_DIR%" mkdir "%KBEE_PLUGIN_DIR%"
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbee_bigtbl.obj kbee_bigtbl.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbee_bigtbl.dll kbee_bigtbl.obj /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbee_bigtbl.dll
copy /y kbee_bigtbl.dll "%KBEE_PLUGIN_DIR%" >nul || exit /b 1
if exist "kbee_bigtbl.ini" copy /y kbee_bigtbl.ini "%KBEE_PLUGIN_DIR%\" >nul
goto :EOF

:build_saveguard
echo === Compiling kbse_saveguard.dll ===
cl /nologo /utf-8 /O2 /MT /GS- /c /Fokbse_saveguard.obj kbse_saveguard.cpp
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
link /nologo /DLL /OUT:kbse_saveguard.dll kbse_saveguard.obj user32.lib shell32.lib /SUBSYSTEM:WINDOWS
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
echo OK: kbse_saveguard.dll
copy /y kbse_saveguard.dll "%PLUGIN_DIR%" >nul || exit /b 1
if exist "kbse_saveguard.ini" copy /y kbse_saveguard.ini "%PLUGIN_DIR%\" >nul
goto :EOF

:end
popd
echo === Done ===
goto :EOF

rem -- shared helpers --------------------------------------------------------
:compute_fp
rem version.dll proxy and kbse.dll are built from the same source in one run,
rem so both carry the same KBSE_BUILD_ID. The core refuses to run a half-updated
rem install (see CheckCoreBuildSkew in kbse_core.cpp).
set "PSMODULEPATH_SAVE=%PSMODULEPATH%"
set "PSMODULEPATH=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules;C:\Program Files\WindowsPowerShell\Modules"
set KBSE_FP_A=
set KBSE_FP_B=
for /f %%i in ('powershell -NoProfile -Command "(Get-FileHash kbse_core.cpp -Algorithm SHA256).Hash.Substring(0,8)"') do set KBSE_FP_A=%%i
for /f %%i in ('powershell -NoProfile -Command "(Get-FileHash PluginAPI.h -Algorithm SHA256).Hash.Substring(0,8)"') do set KBSE_FP_B=%%i
set "PSMODULEPATH=%PSMODULEPATH_SAVE%"
set "PSMODULEPATH_SAVE="
set KBSE_FP=%KBSE_FP_A%%KBSE_FP_B%
if not "%KBSE_FP%"=="" goto fp_ok
echo WARNING: KBSE_BUILD_ID fingerprint could not be computed - falling back to "dev", version-skew guard DISABLED
set KBSE_FP=dev
:fp_ok
echo Build fingerprint: %KBSE_FP%
goto :EOF
