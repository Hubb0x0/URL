@echo off
rem ============================================================
rem  URL-sentinel : scan gros volume (mode HQ, rapide)
rem  Usage :
rem    - double-clic  -> utilise seeds.txt (ou demande le chemin)
rem    - glisser-deposer un fichier .txt SUR ce .bat -> l'utilise
rem ============================================================
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title URL-sentinel - scan gros volume

echo ============================================================
echo   URL-sentinel : scan gros volume (mode HQ, rapide)
echo ============================================================
echo.

rem --- 1) Fichier de seeds : argument glisse-depose, sinon seeds.txt, sinon demande
set "SEEDS=%~1"
if "%SEEDS%"=="" set "SEEDS=seeds.txt"
if not exist "%SEEDS%" goto ask_seeds
goto have_seeds

:ask_seeds
echo Fichier de seeds introuvable : "%SEEDS%"
echo.
set /p "SEEDS=Chemin du fichier de seeds (une URL par ligne) : "
if not exist "%SEEDS%" (
  echo.
  echo [ERREUR] Fichier introuvable : "%SEEDS%"
  echo.
  pause
  exit /b 1
)

:have_seeds
rem --- Compte des seeds (info)
set "N=0"
for /f %%A in ('type "%SEEDS%" ^| find /c /v ""') do set "N=%%A"
echo Seeds : %N% ligne(s)   (%SEEDS%)
echo.

rem --- 2) Nom de sortie (reprenable) : base sur le nom du fichier de seeds
if not exist "results" mkdir "results"
set "BASE=%~n1"
if "%BASE%"=="" for %%F in ("%SEEDS%") do set "BASE=%%~nF"
if "%BASE%"=="" set "BASE=scan"
set "OUT=results\%BASE%.ndjson"

rem --- 3) Seeds en parallele (levier n1 de vitesse), defaut 48, max 64
set "DW=48"
set /p "DW=Seeds en parallele [Entree=48, max 64] : "
if "%DW%"=="" set "DW=48"

rem --- 4) Mode
echo.
echo   [1] RAPIDE       async, le plus vite (ecrit le resultat a la FIN)
echo   [2] REPRENABLE   ecrit au fil de l'eau, reprend si coupure (un peu moins vite)
echo.
set "MODE=1"
set /p "MODE=Ton choix [Entree=1] : "
if "%MODE%"=="2" goto mode_safe

:mode_fast
echo.
echo ------------------------------------------------------------
echo  Mode RAPIDE (async) ^| workers=%DW% ^| sortie=%OUT%
echo ------------------------------------------------------------
echo.
python generate_urls.py -i "%SEEDS%" --hq --async --discover-workers %DW% --resume -o "%OUT%"
goto done

:mode_safe
echo.
echo ------------------------------------------------------------
echo  Mode REPRENABLE ^| workers=%DW% ^| threads=20 ^| sortie=%OUT%
echo  (relance ce .bat apres une coupure : il reprend tout seul)
echo ------------------------------------------------------------
echo.
python generate_urls.py -i "%SEEDS%" --hq --discover-workers %DW% --threads 20 --resume -o "%OUT%"
goto done

:done
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
  echo [OK] Termine. Resultats : %OUT%
) else (
  echo [!] Arret ^(code %RC%^). Relance ce .bat pour REPRENDRE la ou ca s'est arrete.
)
echo.
pause
endlocal
