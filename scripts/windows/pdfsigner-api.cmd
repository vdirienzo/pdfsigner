@echo off
set "PDFSIGNER_LAUNCH_MODE=api"
"%~dp0PDFSignerCLI.exe" %*
exit /b %ERRORLEVEL%
