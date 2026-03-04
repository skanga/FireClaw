@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "LIB_DIR=%SCRIPT_DIR%lib"

java -cp "%CLASS_DIR%;%LIB_DIR%\*" ValidateProxy.java %*
exit /b %ERRORLEVEL%
