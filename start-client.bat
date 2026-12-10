@echo off
title HURRICANE VPN - Client Core
rem ============================================================
rem  Edit 3 baris di bawah ini dengan alamat server kamu,
rem  lalu klik dua kali file ini. Biarkan jendela ini terbuka
rem  selama memakai HURRICANE VPN di browser.
rem ============================================================
set SERVER=ALAMAT_SERVER:1080
set USERNAME=jack
set PASSWORD=passwordkuat

hurricane-vpn.exe --upstream %SERVER% --upstream-user %USERNAME% --upstream-pass %PASSWORD%
pause
