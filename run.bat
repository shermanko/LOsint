@echo off
chcp 65001 >nul
title LOsint — OSINT Automation Suite
if "%1"=="MAXIMIZED" goto RUN
start /max "" "%~f0" MAXIMIZED
exit /b

:RUN
cd /d "%~dp0"
python main.py
pause
