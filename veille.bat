@echo off
rem ============================================================
rem  URL-sentinel - veille (double-clic)
rem  Lance une veille sur sites.txt et ouvre le rapport.
rem ============================================================
setlocal
cd /d "%~dp0"
title URL-sentinel - veille

set "PY=python"
where python >nul 2>&1 || set "PY=py -3"
%PY% --version >nul 2>&1 || (
  echo [ERREUR] Python n'est pas installe ou pas dans le PATH.
  echo Installez-le depuis https://www.python.org/downloads/ ^(cochez "Add to PATH"^).
  pause & exit /b 1
)

rem Dependances (1er lancement)
%PY% -c "import requests" >nul 2>&1 || %PY% -m pip install -r requirements.txt

rem Cree sites.txt depuis le modele au 1er lancement
if not exist sites.txt (
  copy sites.example.txt sites.txt >nul
  echo.
  echo [!] sites.txt vient d'etre cree a partir du modele.
  echo     Ouvrez-le, mettez VOS cibles autorisees ^(une par ligne^), puis relancez.
  echo.
  notepad sites.txt
  pause & exit /b 0
)

echo.
echo ============================================================
echo   URL-sentinel : veille en cours...
echo   ^(le rapport s'ouvrira automatiquement a la fin^)
echo ============================================================
echo.

%PY% sentinel.py -t sites.txt

echo.
pause
