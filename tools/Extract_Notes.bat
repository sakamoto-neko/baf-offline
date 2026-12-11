@echo off
cd /d "%~dp0"
set PY=
where py >NUL 2>NUL && set PY=py -3
if not defined PY where python >NUL 2>NUL && set PY=python
if not defined PY if exist "F:\Python\python.exe" set PY="F:\Python\python.exe"
if not defined PY (
  echo Python 3 was not found.
  pause
  exit /b 1
)
rem Copies the 5-key note graphics out of Datas.sac into Datas_notes (read only, nothing else changes)
%PY% "%~dp0baf_datas_tool.py" extract "%~dp0Datas" "%~dp0Datas_notes" noteimage\keyskin\5key\
pause
