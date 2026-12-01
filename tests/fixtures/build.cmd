@echo off
rem Rebuilds the test fixtures.
rem
rem sample.dll and sample.exe come from sample.cs, compiled by the Roslyn C#
rem compiler that ships with Visual Studio 2022 (or the Build Tools) against
rem the .NET Framework 4.x mscorlib. /deterministic makes the output
rem byte-for-byte reproducible: the MVID is a hash of the content and the
rem PE timestamp is not the build time. Set CSC to use another csc.exe.
rem sample-public.snk holds only a public key: /publicsign stores it and sets
rem the strong-name flag without a private key.
rem
rem edge.dll comes from edge.il, assembled by the ilasm.exe of .NET Framework
rem 4.x: it holds the signature forms C# never emits. ilasm has no
rem deterministic mode, so normalize_ilasm.py (Python 3) fixes the timestamp
rem and the MVID afterwards.
setlocal
cd /d "%~dp0"
if not defined CSC (
  for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -find MSBuild\**\Bin\Roslyn\csc.exe`) do set "CSC=%%i"
)
if not defined CSC (echo error: Roslyn csc.exe not found; set CSC & exit /b 1)
set "FX=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319"
if not exist "%FX%\mscorlib.dll" set "FX=%WINDIR%\Microsoft.NET\Framework\v4.0.30319"
set FLAGS=/nologo /noconfig /nostdlib+ /deterministic+ /debug- /optimize+ /unsafe+ /langversion:latest /filealign:512 "/r:%FX%\mscorlib.dll" /publicsign+ /keyfile:sample-public.snk

"%CSC%" %FLAGS% /target:library /out:sample.dll sample.cs || exit /b 1
"%CSC%" %FLAGS% /target:exe /platform:anycpu32bitpreferred /define:SAMPLE_EXE /out:sample.exe sample.cs || exit /b 1

"%FX%\ilasm.exe" /nologo /quiet /dll /output=edge.dll edge.il || exit /b 1
python normalize_ilasm.py edge.dll || exit /b 1
dir /b *.dll *.exe
exit /b 0
