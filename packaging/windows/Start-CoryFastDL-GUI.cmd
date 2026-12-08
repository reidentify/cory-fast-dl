@echo off
setlocal
title Cory Fast DL - Local Accelerated Gateway & Zero-CDN GUI
cd /d "%~dp0"
echo Starting Cory Fast DL local Zero-CDN GUI on http://127.0.0.1:18990 ...
echo Keep this console window open while transfers are active. Press Ctrl+C to stop.
"%~dp0cory-fast-dl.exe" gui
endlocal
