@echo off
title SentinelAI
cd /d "%~dp0"
wsl.exe -u root -- bash scripts/demo.sh
pause
