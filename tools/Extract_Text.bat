@echo off
cd /d "%~dp0"
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY where python >nul 2>nul && set PY=python
if not defined PY if exist "F:\Python\python.exe" set PY="F:\Python\python.exe"
if not defined PY (
  echo Python 3 was not found.
  pause
  exit /b 1
)
%PY% "%~dp0baf_datas_tool.py" extract-text
pause
