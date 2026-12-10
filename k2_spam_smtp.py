#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KICH BAN 2 - Gui email hang loat qua SMTP, san sang cho target Internet.

Hai che do:
  relay    : dang nhap mot SMTP relay (Gmail/SES/Mailgun...) roi gui
             -> hop le, co TLS, co App Password
  direct-mx: tu phan tich ban ghi MX cua tung domain nguoi nhan va giao truc
             tiep toi mail server cua ho (port 25, khong can auth)
             -> dung cho ha tang gui hang loat, khong qua relay

Tinh nang:
  - STARTTLS / SMTPS / SMTP thuong; EHLO, MAIL FROM, RCPT TO, DATA chuan
  - Nhieu worker song song, gioi han rate toan cuc, delay moi mail
  - Retry 4xx co backoff; 5xx coi la permanent; tu ket noi lai khi bi ngap
  - Cache ket noi theo domain (direct-mx) va theo worker (relay)
  - Personalization {email} {name} {domain} {index} trong subject/body
  - Recipient file CSV: "email" hoac "email,name"
  - Header tuy chinh, List-Unsubscribe, Reply-To, HTML alternative
  - --dry-run: chi ghi .eml + in ke hoach MX, khong gui that

Vi du:
  # relay Gmail
  python3 k2_spam_smtp.py --mode relay --host smtp.gmail.com --port 587 \
      --tls starttls --user me@gmail.com --to a@example.com \
      --subject "Hello {name}" --body "..." --count 3

  # direct-to-MX (can outbound port 25)
  python3 k2_spam_smtp.py --mode direct-mx --from noreply@yourdomain.tld \
      --to-file list.csv --subject "Xin chao {name}" --body-file body.txt \
      --workers 8 --delay 1

  # xem ke hoach + tao .eml, khong gui
  python3 k2_spam_smtp.py --mode direct-mx --dry-run --from a@b.tld \
      --to x@gmail.com --to y@outlook.com --subject Hi --body Hello --save-dir out
"""
from __future__ import annotations

import argparse
import getpass
import os
import queue
import random
import re
import shutil
import smtplib
import ssl
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

VERSION = "2.0"
MX_RE = re.compile(r"(\d+)\s+(\S+)")


# --------------------------------------------------------------------------- #
# utils
# --------------------------------------------------------------------------- #
def eprint(*a, **k):
    print(*a, file=sys.stderr, **k)


class RateLimiter:
    def __init__(self, rate: float):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(self._next, now)
            self._next = slot + self.interval
        d = slot - time.monotonic()
        if d > 0:
            time.sleep(d)


@dataclass
class Recipient:
    email: str
    name: str = ""

    @property
    def domain(self) -> str:
        return self.email.rsplit("@", 1)[-1].lower()


def parse_recipients(args) -> list[Recipient]:
    out, seen = [], set()

    def add(raw: str) -> None:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            return
        if "," in raw:
            email, name = raw.split(",", 1)
        elif ";" in raw:
            email, name = raw.split(";", 1)
        else:
            email, name = raw, ""
        email, name = email.strip(), name.strip().strip('"')
        if "@" not in email or email in seen:
            return
        seen.add(email)
        out.append(Recipient(email, name or email.split("@")[0]))

    for r in args.to or []:
        add(r)
    if args.to_file:
        with open(args.to_file, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                add(line)
    return out


def personalize(text: str, rcpt: Recipient, index: int) -> str:
    if not text:
        return text
    return (text.replace("{email}", rcpt.email)
                .replace("{name}", rcpt.name)
                .replace("{domain}", rcpt.domain)
                .replace("{index}", str(index)))


def build_message(args, rcpt: Recipient, index: int) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = args.from_addr or args.envelope_from or args.user
    msg["To"] = f"{rcpt.name} <{rcpt.email}>" if rcpt.name != rcpt.email else rcpt.email
    msg["Subject"] = personalize(args.subject, rcpt, index)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=(args.from_addr or "lab.local").split("@")[-1])
    if args.reply_to:
        msg["Reply-To"] = args.reply_to
    if args.unsubscribe:
        msg["List-Unsubscribe"] = f"<{args.unsubscribe}>"
    for raw in args.header or []:
        if ":" in raw:
            k, v = raw.split(":", 1)
            msg[k.strip()] = v.strip()

    body = args.body
    if args.body_file:
        with open(args.body_file, "r", encoding="utf-8") as fh:
            body = fh.read()
    body = personalize(body, rcpt, index)

    if args.html:
        msg.set_content(body, subtype="plain", charset="utf-8")
        msg.add_alternative(body, subtype="html", charset="utf-8")
    else:
        msg.set_content(body, charset="utf-8")

    if args.count > 1 and args.number_subject:
        msg.replace_header("Subject",
                           f"{msg['Subject']} [{index}/{args.count}]")
    return msg


# --------------------------------------------------------------------------- #
# MX resolution
# --------------------------------------------------------------------------- #
_mx_cache: dict[str, list[str]] = {}
_mx_lock = threading.Lock()


def resolve_mx(domain: str) -> list[str]:
    with _mx_lock:
        if domain in _mx_cache:
            return _mx_cache[domain]

    hosts: list[str] = []
    # 1) dnspython neu co
    try:
        import dns.resolver  # type: ignore

        answers = dns.resolver.resolve(domain, "MX", lifetime=5)
        pairs = sorted((int(r.preference), str(r.exchange).rstrip(".")) for r in answers)
        hosts = [h for _, h in pairs]
    except Exception:
        # 2) dig
        if shutil.which("dig"):
            try:
                res = subprocess.run(["dig", "+short", "+time=3", "+tries=1", "MX", domain],
                                     capture_output=True, text=True, timeout=8)
                pairs = []
                for line in res.stdout.splitlines():
                    m = MX_RE.search(line)
                    if m:
                        pairs.append((int(m.group(1)), m.group(2).rstrip(".")))
                hosts = [h for _, h in sorted(pairs)]
            except Exception:
                hosts = []
    if not hosts:
        hosts = [domain]  # fallback: A record cua domain
    with _mx_lock:
        _mx_cache[domain] = hosts
    return hosts


# --------------------------------------------------------------------------- #
# Sender
# --------------------------------------------------------------------------- #
class Sender:
    def __init__(self, args, limiter: RateLimiter):
        self.args = args
        self.limiter = limiter
        self.stats_lock = threading.Lock()
        self.sent = 0
        self.failed = 0
        self.permanent = 0
        self.errors: dict[str, int] = {}

    # -- connection helpers --
    def _relay_connect(self) -> smtplib.SMTP:
        a = self.args
        if a.tls == "ssl":
            srv = smtplib.SMTP_SSL(a.host, a.port, timeout=a.timeout,
                                   local_hostname=a.helo,
                                   context=ssl.create_default_context())
        else:
            srv = smtplib.SMTP(a.host, a.port, timeout=a.timeout,
                               local_hostname=a.helo)
        srv.ehlo()
        if a.tls == "starttls" and srv.has_extn("starttls"):
            srv.starttls(context=ssl.create_default_context())
            srv.ehlo()
        if a.user:
            srv.login(a.user, a.password)
        return srv

    def _mx_connect(self, mx: str) -> smtplib.SMTP:
        a = self.args
        srv = smtplib.SMTP(mx, 25, timeout=a.timeout, local_hostname=a.helo)
        srv.ehlo()
        if srv.has_extn("starttls"):
            try:
                srv.starttls(context=ssl._create_unverified_context())
                srv.ehlo()
            except Exception:
                pass
        return srv

    # -- worker --
    def _worker(self, q: "queue.Queue", total: int, worker_id: int) -> None:
        a = self.args
        session: smtplib.SMTP | None = None
        session_key = ""
        per_conn = 0

        def close() -> None:
            nonlocal session, session_key, per_conn
            if session is not None:
                try:
                    session.quit()
                except Exception:
                    try:
                        session.close()
                    except Exception:
                        pass
            session, session_key, per_conn = None, "", 0

        while True:
            item = q.get()
            if item is None:
                break
            idx, rcpt = item
            self.limiter.wait()
            if a.delay:
                time.sleep(a.delay * random.uniform(0.7, 1.3))

            msg = build_message(a, rcpt, idx)
            envelope_from = a.envelope_from or a.from_addr or a.user

            for attempt in range(1, a.retries + 2):
                try:
                    if a.mode == "relay":
                        key = f"relay:{a.host}:{a.port}"
                        if session is None or session_key != key or per_conn >= a.max_per_conn:
                            close()
                            session = self._relay_connect()
                            session_key, per_conn = key, 0
                        srv = session
                    else:
                        mxs = resolve_mx(rcpt.domain)
                        mx = mxs[0]
                        key = f"mx:{mx}"
                        if session is None or session_key != key or per_conn >= a.max_per_conn:
                            close()
                            session = self._mx_connect(mx)
                            session_key, per_conn = key, 0
                        srv = session

                    srv.send_message(msg, from_addr=envelope_from,
                                     to_addrs=[rcpt.email])
                    per_conn += 1
                    with self.stats_lock:
                        self.sent += 1
                    print(f"[{idx}/{total}] OK   {rcpt.email} "
                          f"via {session_key} ({len(msg.as_bytes())}B)")
                    break

                except smtplib.SMTPAuthenticationError as exc:
                    with self.stats_lock:
                        self.failed += 1
                        self.permanent += 1
                    eprint(f"[{idx}/{total}] AUTH FAIL: {exc.smtp_code} {exc.smtp_error!r}")
                    close()
                    break

                except smtplib.SMTPRecipientsRefused as exc:
                    with self.stats_lock:
                        self.failed += 1
                        self.permanent += 1
                    eprint(f"[{idx}/{total}] RCPT REFUSED {rcpt.email}: {exc.recipients}")
                    break

                except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError,
                        smtplib.SMTPHeloError, TimeoutError, OSError) as exc:
                    close()
                    if attempt <= a.retries:
                        wait = min(2 ** attempt, 20) + random.uniform(0, 1)
                        eprint(f"[{idx}/{total}] loi tam thoi ({type(exc).__name__}: "
                               f"{exc}) - thu lai sau {wait:.1f}s")
                        time.sleep(wait)
                        continue
                    with self.stats_lock:
                        self.failed += 1
                        self.errors[type(exc).__name__] = \
                            self.errors.get(type(exc).__name__, 0) + 1
                    eprint(f"[{idx}/{total}] FAIL {rcpt.email} ({type(exc).__name__}: {exc})")
                    break

                except smtplib.SMTPResponseException as exc:
                    code = int(getattr(exc, "smtp_code", 0) or 0)
                    if 400 <= code < 500 and attempt <= a.retries:
                        close()
                        time.sleep(min(2 ** attempt, 20))
                        continue
                    with self.stats_lock:
                        self.failed += 1
                        if 500 <= code < 600:
                            self.permanent += 1
                        self.errors[f"smtp_{code}"] = self.errors.get(f"smtp_{code}", 0) + 1
                    eprint(f"[{idx}/{total}] FAIL {rcpt.email} (SMTP {code}: {exc.smtp_error!r})")
                    close()
                    break

                except Exception as exc:
                    close()
                    with self.stats_lock:
                        self.failed += 1
                        self.errors[type(exc).__name__] = \
                            self.errors.get(type(exc).__name__, 0) + 1
                    eprint(f"[{idx}/{total}] FAIL {rcpt.email} ({type(exc).__name__}: {exc})")
                    break

        close()

    def run(self, recipients: list[Recipient]) -> int:
        a = self.args
        messages: list[tuple[int, Recipient]] = []
        idx = 0
        for rcpt in recipients:
            for _ in range(a.count):
                idx += 1
                messages.append((idx, rcpt))
        total = len(messages)

        # ke hoach MX
        if a.mode == "direct-mx":
            domains = sorted({r.domain for r in recipients})
            print(f"[*] Direct-to-MX: {len(domains)} domain")
            for d in domains:
                print(f"    {d:<32} -> {', '.join(resolve_mx(d)[:3])}")

        if a.dry_run:
            os.makedirs(a.save_dir, exist_ok=True)
            for i, (n, rcpt) in enumerate(messages):
                msg = build_message(a, rcpt, n)
                safe = rcpt.email.replace("@", "_at_").replace("/", "_")
                path = os.path.join(a.save_dir, f"{int(time.time())}_{i:05d}_{safe}.eml")
                with open(path, "wb") as fh:
                    fh.write(msg.as_bytes())
            print(f"[*] Dry-run: ghi {total} file .eml vao {a.save_dir}/ (khong gui)")
            return 0

        print(f"[*] Gui {total} mail | mode={a.mode} | workers={a.workers} | "
              f"rate={a.rate or 'unlimited'}/s | retries={a.retries}")
        q: "queue.Queue" = queue.Queue()
        for item in messages:
            q.put(item)
        for _ in range(max(1, a.workers)):
            q.put(None)

        t0 = time.monotonic()
        threads = [threading.Thread(target=self._worker, args=(q, total, w), daemon=True)
                   for w in range(max(1, a.workers))]
        for t in threads:
            t.start()
        try:
            while any(t.is_alive() for t in threads):
                for t in threads:
                    t.join(timeout=0.5)
        except KeyboardInterrupt:
            eprint("\n[!] Ctrl+C - dung sau mail dang gui")
            while not q.empty():
                try:
                    q.get_nowait()
                except queue.Empty:
                    break
        dt = time.monotonic() - t0

        print(f"\n[*] Ket qua: sent={self.sent} failed={self.failed} "
              f"(permanent={self.permanent}) trong {dt:.1f}s "
              f"({self.sent / max(dt, 1e-9):.2f} mail/s)")
        if self.errors:
            print("[*] Loi: " + ", ".join(f"{k}={v}" for k, v in
                                          sorted(self.errors.items(), key=lambda kv: -kv[1])[:8]))
        return 0 if self.sent == total else (1 if self.sent else 2)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Kich ban 2: gui email hang loat (relay hoac direct-to-MX).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("--mode", choices=["relay", "direct-mx"], default="relay")
    p.add_argument("--host", default="smtp.gmail.com", help="relay host (mode relay)")
    p.add_argument("--port", type=int, default=587)
    p.add_argument("--tls", choices=["starttls", "ssl", "none"], default="starttls")
    p.add_argument("--user", help="tai khoan relay")
    p.add_argument("--password", help="mat khau relay (mac dinh $SMTP_PASSWORD)")
    p.add_argument("--from", dest="from_addr", help="header From")
    p.add_argument("--envelope-from", help="MAIL FROM (mac dinh = --from)")
    p.add_argument("--reply-to")
    p.add_argument("--helo", default=None, help="ten HELO/EHLO")
    p.add_argument("--unsubscribe", help="URL cho List-Unsubscribe")
    p.add_argument("--to", action="append", help='"email" hoac "email,ten"')
    p.add_argument("--to-file", help="CSV: email[,ten] moi dong")
    p.add_argument("--subject", default="Hello {name}")
    p.add_argument("--body", default="Noi dung")
    p.add_argument("--body-file")
    p.add_argument("--html", action="store_true")
    p.add_argument("--header", action="append", help='"X-Key: value"')
    p.add_argument("--count", type=int, default=1, help="so mail/nguoi nhan")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--rate", type=float, default=0, help="mail/giay toan cuc (0=unlimited)")
    p.add_argument("--delay", type=float, default=0.0, help="nghi moi mail (giay)")
    p.add_argument("--retries", type=int, default=2)
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--max-per-conn", type=int, default=50,
                   help="so mail tren 1 ket nong truoc khi reconnect")
    p.add_argument("--number-subject", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--save-dir", default="mail_out")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return p


def main() -> int:
    args = build_parser().parse_args()
    if args.mode == "relay" and not args.password and args.user:
        args.password = os.environ.get("SMTP_PASSWORD", "")
        if not args.password:
            args.password = getpass.getpass("SMTP password: ")
    recipients = parse_recipients(args)
    if not recipients:
        eprint("[-] Chua co nguoi nhan (--to / --to-file)")
        return 2
    if not (args.from_addr or args.envelope_from or args.user):
        eprint("[-] Can --from (hoac --user o mode relay)")
        return 2
    sender = Sender(args, RateLimiter(args.rate))
    return sender.run(recipients)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        eprint("\n[!] Da huy.")
        raise SystemExit(130)
