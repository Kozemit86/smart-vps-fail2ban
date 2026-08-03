#!/usr/bin/env python3
"""
Скрипт для интеллектуального анализа системных логов (SSH и Nginx).
Ищет аномальную активность и отправляет команды на блокировку в Fail2Ban.
"""

import re
import subprocess
from collections import Counter, defaultdict

# --- НАСТРОЙКИ ---
SSH_LOG = "/var/log/auth.log"
NGINX_LOG = "/var/log/nginx/access.log"

SSH_THRESHOLD = 20    # Максимум неудачных попыток SSH перед баном
NGINX_THRESHOLD = 50  # Максимум подозрительных запросов Nginx перед баном


def analyze_ssh():
    """Анализ логов SSH на предмет агрессивного или 'тихого' брутфорса"""
    print("[*] Анализ логов SSH...")
    
    # Регулярное выражение для поиска IP с неудачным входом
    pattern = r"Failed password.*from\s+(\d+\.\d+\.\d+\.\d+)"
    
    try:
        with open(SSH_LOG, "r", encoding="utf-8") as f:
            data = f.read()
            
        ips = re.findall(pattern, data)
        counter = Counter(ips)
        
        for ip, count in counter.items():
            if count > SSH_THRESHOLD:
                print(f"[!] IP {ip} превысил лимит SSH ({count}/{SSH_THRESHOLD}). Бан.")
                # Вызываем fail2ban-client для блокировки IP в стандартной секции sshd
                subprocess.run(["fail2ban-client", "set", "sshd", "banip", ip], check=False)
                
    except FileNotFoundError:
        print(f"[-] Файл лога SSH не найден: {SSH_LOG}")


def analyze_nginx():
    """Анализ логов веб-сервера Nginx на поиск сканеров и ботов"""
    print("[*] Анализ логов Nginx...")
    
    # Паттерн для разбора строки Nginx: IP, Метод, Путь, HTTP-код
    pattern = r"(\d+\.\d+\.\d+\.\d+)\s.*\s\"(POST|GET)\s(.+?)\".*\s(\d{3})"
    suspicious = defaultdict(int)
    
    try:
        with open(NGINX_LOG, "r", encoding="utf-8") as f:
            for line in f:
                m = re.search(pattern, line)
                if not m:
                    continue
                    
                ip, method, path, code = m.groups()
                
                # Условие аномалии: частые 404 ошибки или стук в админку/WP
                if code == "404" or "login" in path or "wp-admin" in path:
                    suspicious[ip] += 1
                    
        for ip, score in suspicious.items():
            if score > NGINX_THRESHOLD:
                print(f"[!] IP {ip} превысил лимит Nginx подозрительных действий ({score}/{NGINX_THRESHOLD}). Бан.")
                # Вызываем fail2ban-client для блокировки IP в секции nginx
                subprocess.run(["fail2ban-client", "set", "nginx", "banip", ip], check=False)
                
    except FileNotFoundError:
        print(f"[-] Файл лога Nginx не найден: {NGINX_LOG}")


if __name__ == "__main__":
    # Запуск комплексного анализа логов
    analyze_ssh()
    analyze_nginx()
    print("[*] Анализ логов успешно завершен.")
