@echo off
setlocal EnableExtensions
title NetGuard Code Signing Pipeline
cd /d "%~dp0"

rem ------------------------------------------------------------------
rem NetGuard code signing pipeline (sign_all.cmd)
rem Signs the six release artifacts with Authenticode SHA-256
rem signatures through the in-box Windows PowerShell - no signtool /
rem Windows SDK dependency, works on an isolated intranet build box.
rem
rem Certificate input for signing (exactly ONE of the two):
rem   NG_SIGN_THUMBPRINT  exact certificate thumbprint, looked up in
rem                       Cert:\CurrentUser\My then Cert:\LocalMachine\My
rem   NG_SIGN_PFX + NG_SIGN_PFX_PASS
rem                       PFX file + password, loaded into an EPHEMERAL
rem                       key set in memory - never installed into a
rem                       persistent certificate store
rem Optional:
rem   NG_SIGN_TSA         RFC 3161 timestamp server URL, passed to
rem                       -TimestampServer. Usually UNSET in an isolated
rem                       intranet - without a timestamp the signature
rem                       stays valid exactly for the certificate
rem                       lifetime.
rem   NG_SIGN_PUBLISHER   verify-time check: the signer Subject must
rem                       contain this text.
rem
rem Targets: NetGuardSetup.exe, the three watermark exes in the client bin\
rem folder, the server exe and the optional NetGuardClientSetup.exe bundle.
rem Missing CLIENT files are hard failures; missing SERVER/bundle files warn.
rem /sign-bundle signs ONLY the bundle after the inner payload was signed.
rem NG_SIGN_PFX_PASS is read from the environment by PowerShell and is
rem NEVER echoed or logged by this script.
rem
rem Usage:
rem   sign_all.cmd            sign the artifacts, then verify
rem   sign_all.cmd /verify    verify existing signatures only
rem   sign_all.cmd /sign-bundle  sign only NetGuardClientSetup.exe, then verify
rem Exit codes: 0 all signatures valid, 1 any failure, 2 usage error.
rem ------------------------------------------------------------------

set "MODE=SIGN_VERIFY"
if not "%~2"=="" goto :USAGE
if not "%~1"=="" if /i not "%~1"=="/verify" if /i not "%~1"=="/sign-bundle" goto :USAGE
if /i "%~1"=="/verify" set "MODE=VERIFY_ONLY"
if /i "%~1"=="/sign-bundle" set "MODE=SIGN_BUNDLE"

if "%MODE%"=="VERIFY_ONLY" goto :VERIFY

if defined NG_SIGN_THUMBPRINT if defined NG_SIGN_PFX goto :USAGE_BOTH
if not defined NG_SIGN_THUMBPRINT if not defined NG_SIGN_PFX goto :USAGE
if not defined NG_SIGN_THUMBPRINT if not defined NG_SIGN_PFX_PASS goto :USAGE

echo ======================================================================
echo  NetGuard code signing pipeline - SIGN then VERIFY
echo  Hash: SHA256   Certificate input: NG_SIGN_THUMBPRINT or NG_SIGN_PFX
if defined NG_SIGN_TSA (echo  Timestamp server: NG_SIGN_TSA is set) else echo  Timestamp server: not set
if defined NG_SIGN_PUBLISHER (echo  Publisher check: NG_SIGN_PUBLISHER is set) else echo  Publisher check: not set
echo ======================================================================

powershell -NoProfile -Command "$ErrorActionPreference='Stop';$c=$null;if($env:NG_SIGN_THUMBPRINT){$t=$env:NG_SIGN_THUMBPRINT.Trim();$c=Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $t } | Select-Object -First 1;if(-not $c){$c=Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $t } | Select-Object -First 1};if(-not $c){Write-Output ('[X] NG_SIGN_THUMBPRINT not found in Cert:\CurrentUser\My or Cert:\LocalMachine\My: '+$t);exit 1}}else{$p=$env:NG_SIGN_PFX;if(-not (Test-Path -LiteralPath $p)){Write-Output ('[X] NG_SIGN_PFX file not found: '+$p);exit 1};$k=[System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet;$c=New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($p,$env:NG_SIGN_PFX_PASS,$k);if(-not $c.HasPrivateKey){Write-Output '[X] the certificate has no private key';exit 1}};Write-Output ('[SIGN] certificate: '+$c.Subject);$mode='%MODE%';$cli=@('release\client\NetGuardSetup.exe','release\client\bin\WatermarkOverlay.exe','release\client\bin\WatermarkGuard.exe','release\client\bin\WatermarkService.exe');$srv=@('release\server\WatermarkServer.exe');$bundle=@('release\client\NetGuardClientSetup.exe');$todo=@();if($mode -eq 'SIGN_BUNDLE'){foreach($x in $bundle){if(Test-Path -LiteralPath $x){$todo+=$x}else{Write-Output ('[X] missing BUNDLE file: '+$x);exit 1}}}else{foreach($x in $cli){if(Test-Path -LiteralPath $x){$todo+=$x}else{Write-Output ('[X] missing CLIENT file: '+$x);exit 1}};foreach($x in $srv){if(Test-Path -LiteralPath $x){$todo+=$x}else{Write-Output ('[WARN] missing SERVER file, skipped: '+$x)}};foreach($x in $bundle){if(Test-Path -LiteralPath $x){$todo+=$x}else{Write-Output ('[WARN] missing BUNDLE file, skipped: '+$x)}}};foreach($x in $todo){if($env:NG_SIGN_TSA){$s=Set-AuthenticodeSignature -FilePath $x -Certificate $c -Hash SHA256 -TimestampServer $env:NG_SIGN_TSA}else{$s=Set-AuthenticodeSignature -FilePath $x -Certificate $c -Hash SHA256};if($s.Status -ne 'Valid'){Write-Output ('[X] sign failed: '+$x+' -> '+$s.Status+' '+$s.StatusMessage);exit 1};Write-Output ('[OK] signed: '+$x)};exit 0"
if errorlevel 1 goto :FAIL
echo.

:VERIFY
echo ======================================================================
echo  NetGuard code signing pipeline - VERIFY
echo ======================================================================
powershell -NoProfile -Command "$ErrorActionPreference='Stop';$mode='%MODE%';$cli=@('release\client\NetGuardSetup.exe','release\client\bin\WatermarkOverlay.exe','release\client\bin\WatermarkGuard.exe','release\client\bin\WatermarkService.exe');$srv=@('release\server\WatermarkServer.exe');$bundle=@('release\client\NetGuardClientSetup.exe');$todo=@();foreach($x in $cli){if(Test-Path -LiteralPath $x){$todo+=$x}else{Write-Output ('[X] missing CLIENT file: '+$x);exit 1}};foreach($x in $srv){if(Test-Path -LiteralPath $x){$todo+=$x}else{Write-Output ('[WARN] missing SERVER file, skipped: '+$x)}};foreach($x in $bundle){if(Test-Path -LiteralPath $x){$todo+=$x}else{if($mode -eq 'SIGN_BUNDLE'){Write-Output ('[X] missing BUNDLE file: '+$x);exit 1}else{Write-Output ('[WARN] missing BUNDLE file, skipped: '+$x)}}};$bad=0;foreach($x in $todo){$s=Get-AuthenticodeSignature -FilePath $x;if($s.Status -ne 'Valid'){Write-Output ('[X] NOT VALID: '+$x+' -> '+$s.Status+' '+$s.StatusMessage);$bad=1;continue};if($env:NG_SIGN_PUBLISHER){if(-not ($s.SignerCertificate.Subject -like ('*'+$env:NG_SIGN_PUBLISHER+'*'))){Write-Output ('[X] unexpected signer: '+$x+' -> '+$s.SignerCertificate.Subject);$bad=1;continue}};Write-Output ('[OK] valid: '+$x+' | '+$s.SignerCertificate.Subject)};if($bad -ne 0){exit 1};exit 0"
if errorlevel 1 goto :FAIL

echo ======================================================================
echo  [OK] All signatures valid. Exit code 0.
echo ======================================================================
exit /b 0

:FAIL
echo ======================================================================
echo  [X] Code signing FAILED - see the per-file lines above. Exit code 1.
echo ======================================================================
exit /b 1

:USAGE_BOTH
echo [X] Set exactly ONE certificate input - found both NG_SIGN_THUMBPRINT and NG_SIGN_PFX.
echo.
goto :USAGE

:USAGE
echo Usage: sign_all.cmd [/verify ^| /sign-bundle]
echo.
echo   no arguments    sign the release artifacts, then verify them
echo   /verify         verify existing signatures only
echo   /sign-bundle    sign only NetGuardClientSetup.exe, then verify
echo.
echo Certificate input for signing - set exactly ONE of:
echo   set NG_SIGN_THUMBPRINT=^<certificate thumbprint^>
echo   set NG_SIGN_PFX=^<pfx file^> and set NG_SIGN_PFX_PASS=^<pfx password^>
echo Optional:
echo   set NG_SIGN_TSA=^<timestamp server url^>      usually NOT set in an isolated intranet
echo   set NG_SIGN_PUBLISHER=^<expected subject text^>   extra verify-time check
echo.
echo The certificate itself must be obtained from a CA in the
echo organization's name - this script signs, it cannot register,
echo create or apply for a certificate.
exit /b 2
