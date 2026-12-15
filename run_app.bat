@echo off
cd /d "%~dp0"
python -m src.gui
if errorlevel 1 (
    echo.
    echo Application exited with an error. Check Python installation and try again.
    pause
)
