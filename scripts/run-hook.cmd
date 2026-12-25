@echo off
setlocal
set "NODE_BIN="
if exist "%~dp0.node-path" (
  set /p RECORDED_NODE=<"%~dp0.node-path"
)
if defined RECORDED_NODE if exist "%RECORDED_NODE%" set "NODE_BIN=%RECORDED_NODE%"
if not defined NODE_BIN (
  for %%I in (node.exe) do if not "%%~$PATH:I"=="" if exist "%%~$PATH:I" set "NODE_BIN=%%~$PATH:I"
)
if not defined NODE_BIN if exist "%ProgramFiles%\nodejs\node.exe" set "NODE_BIN=%ProgramFiles%\nodejs\node.exe"
if not defined NODE_BIN if exist "%ProgramFiles(x86)%\nodejs\node.exe" set "NODE_BIN=%ProgramFiles(x86)%\nodejs\node.exe"
if not defined NODE_BIN if exist "%LOCALAPPDATA%\Programs\nodejs\node.exe" set "NODE_BIN=%LOCALAPPDATA%\Programs\nodejs\node.exe"
if not defined NODE_BIN if exist "%NVM_SYMLINK%\node.exe" set "NODE_BIN=%NVM_SYMLINK%\node.exe"
if not defined NODE_BIN if exist "%VOLTA_HOME%\bin\node.exe" set "NODE_BIN=%VOLTA_HOME%\bin\node.exe"
if not defined NODE_BIN if exist "%USERPROFILE%\scoop\shims\node.exe" set "NODE_BIN=%USERPROFILE%\scoop\shims\node.exe"
if not defined NODE_BIN if exist "C:\Program Files\nodejs\node.exe" set "NODE_BIN=C:\Program Files\nodejs\node.exe"
if not defined NODE_BIN set "NODE_BIN=node"
"%NODE_BIN%" "%~dp0hook.mjs"
