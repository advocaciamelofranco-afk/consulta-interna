@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python nao foi encontrado.
  echo Instale Python 3.10 ou superior em https://www.python.org/downloads/
  echo Marque a opcao "Add Python to PATH".
  pause
  exit /b 1
)
python app.py
pause
