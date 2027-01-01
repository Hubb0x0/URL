@echo off
rem ============================================================
rem  URL-sentinel : "mes sites fuient-ils des identifiants ?"
rem  Mode SENSIBLE : sonde uniquement les chemins secrets
rem  (.env/.git/.aws/.ssh/config/dumps/actuator...) sur chaque
rem  host, valide la vivacite, PUIS verifie le contenu (UHQ).
rem  Usage :
rem    - double-clic            -> utilise seeds.txt (ou demande)
rem    - glisser-deposer un .txt SUR ce .bat -> l'utilise
rem ============================================================
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title URL-sentinel - scan secrets

echo ============================================================
echo   URL-sentinel : detection d'identifiants en clair
echo   (.env / .git / .aws / config / dumps / actuator ...)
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
set /p "SEEDS=Chemin du fichier (un host/URL par ligne) : "
if not exist "%SEEDS%" (
  echo.
  echo [ERREUR] Fichier introuvable : "%SEEDS%"
  echo.
  pause
  exit /b 1
)

:have_seeds
set "N=0"
for /f %%A in ('type "%SEEDS%" ^| find /c /v ""') do set "N=%%A"
echo Hosts : %N% ligne(s)   (%SEEDS%)
echo.

rem --- 2) Nom de sortie base sur le fichier de seeds
if not exist "results" mkdir "results"
set "BASE=%~n1"
if "%BASE%"=="" for %%F in ("%SEEDS%") do set "BASE=%%~nF"
if "%BASE%"=="" set "BASE=scan"
set "OUT=results\%BASE%.ndjson"
set "EXP=results\%BASE%-exposed.txt"

rem --- 3) Concurrence (requetes en parallele). Defaut 200.
rem En mode sensible il n'y a PAS de phase decouverte : le seul levier de vitesse
rem est la concurrence de validation/verification.
set "CONC=200"
set /p "CONC=Requetes en parallele [Entree=200] : "
if "%CONC%"=="" set "CONC=200"

echo.
echo ------------------------------------------------------------
echo  Mode SENSIBLE ^| concurrence=%CONC% ^| sortie=%OUT%
echo ------------------------------------------------------------
echo.

python generate_urls.py -i "%SEEDS%" --sensitive --async --async-concurrency %CONC% -o "%OUT%"
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" (
  echo [!] Arret ^(code %RC%^). Relance ce .bat pour refaire le scan.
  echo.
  pause
  exit /b %RC%
)

echo ------------------------------------------------------------
echo  Extraction des expositions CONFIRMEES...
echo ------------------------------------------------------------
python extract_confirmed.py "%OUT%" "%EXP%"

echo.
echo [OK] Termine.
echo   - brut   : %OUT%
echo   - confirme : %EXP%
echo.
pause
endlocal
