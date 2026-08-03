#!/usr/bin/env python3
import sys
import datetime
import requests

ip = sys.argv[1]
fails = sys.argv[2]

timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# Записываем в локальный лог
with open("/var/log/custom-bans.log", "a") as f:
    f.write(f"{timestamp} - BAN: {ip} ({fails} attempts)\n")
