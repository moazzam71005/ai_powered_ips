@echo off
title Nigehbaan
cd /d "%~dp0"
wsl.exe -u root -- bash scripts/demo.sh
pause
