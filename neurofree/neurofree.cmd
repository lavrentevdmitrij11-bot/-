@echo off
rem Запуск без установки в Windows:  neurofree\neurofree.cmd up
setlocal
set "HERE=%~dp0"
set "PYTHONPATH=%HERE%..;%PYTHONPATH%"
if "%PYTHON%"=="" set "PYTHON=python"
"%PYTHON%" -m neurofree %*
