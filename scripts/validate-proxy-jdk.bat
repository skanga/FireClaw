@echo off
setlocal

set "SCRIPT_DIR=%~dp0"

java "%SCRIPT_DIR%ValidateProxyJdk.java" %*
exit /b %ERRORLEVEL%
