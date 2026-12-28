@echo off
rem ============================================================
rem  URL-recon - lanceur
rem  Double-cliquez sur ce fichier pour demarrer l'interface.
rem ============================================================
setlocal
cd /d "%~dp0"
title URL-recon

rem --- Trouver Python (python, sinon le lanceur py) ---
set "PY=python"
where python >nul 2>&1 || set "PY=py -3"
%PY% --version >nul 2>&1 || (
  echo.
  echo [ERREUR] Python n'est pas installe ou pas dans le PATH.
  echo Installez-le depuis https://www.python.org/downloads/ ^(cochez "Add to PATH"^).
  echo.
  pause
  exit /b 1
)

rem --- Dependances : installees seulement si elles manquent ---
%PY% -c "import flask, jinja2, requests" >nul 2>&1 || (
  echo.
  echo Premier lancement : installation des dependances...
  %PY% -m pip install -r requirements.txt
  if errorlevel 1 (
    echo.
    echo [ERREUR] L'installation des dependances a echoue.
    pause
    exit /b 1
  )
)

echo.
echo ============================================================
echo   URL-recon demarre
echo   Interface : http://127.0.0.1:8711
echo   ^(votre navigateur s'ouvre automatiquement^)
echo.
echo   NE FERMEZ PAS cette fenetre tant que vous utilisez l'outil.
echo   Pour arreter : fermez cette fenetre, ou Ctrl+C.
echo ============================================================
echo.

%PY% generate_urls.py --serve

echo.
echo Interface arretee.
pause
