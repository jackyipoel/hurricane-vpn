#!/bin/sh
# HURRICANE VPN - Server mode (jalankan di VPS kamu)
# Edit username/password di bawah, lalu: sh start-server.sh
exec ./hurricane-vpn --listen 0.0.0.0:1080 --auth jack:passwordkuat --key kuncipribadi
