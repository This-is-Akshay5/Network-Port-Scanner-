@echo off
rem NPS launcher for Windows: finds the bundled JAR next to this script, or the
rem local Maven build, quotes every path and preserves the Java exit code.
setlocal

set "DIR=%~dp0"
set "JAR="
for %%F in ("%DIR%NPS-Network-Port-Scanner-*.jar") do if not defined JAR if exist "%%~fF" set "JAR=%%~fF"
if not defined JAR for %%F in ("%DIR%..\target\NPS-Network-Port-Scanner-*.jar") do if not defined JAR if exist "%%~fF" set "JAR=%%~fF"
if not defined JAR (
    echo error: no NPS jar found next to this launcher or in ..\target; run scripts\build.sh or copy the jar here. 1>&2
    exit /b 1
)

if defined JAVA_HOME (
    set "JAVA=%JAVA_HOME%\bin\java.exe"
) else (
    set "JAVA=java"
)

"%JAVA%" %NPS_JAVA_OPTS% -jar "%JAR%" %*
set "RC=%ERRORLEVEL%"
exit /b %RC%