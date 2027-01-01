@echo off
set "PDFSIGNER_LAUNCH_MODE=cli"
"%~dp0PDFSignerCLI.exe" %*
exit /b %ERRORLEVEL%
