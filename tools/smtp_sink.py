#!/usr/bin/env python3
"""SMTP sink de test k2: nhan mail, luu .eml, khong auth, khong TLS."""
import os
import socketserver
import sys
import time

OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/opencode/mailbox"
os.makedirs(OUT, exist_ok=True)
count = 0


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        global count
        self.wfile.write(b"220 sink ESMTP\r\n")
        self.wfile.flush()
        data_mode = False
        buf = []
        while True:
            line = self.rfile.readline()
            if not line:
                break
            if data_mode:
                if line.rstrip(b"\r\n") == b".":
                    data_mode = False
                    count += 1
                    path = os.path.join(OUT, f"{int(time.time()*1000)}_{count:05d}.eml")
                    with open(path, "wb") as fh:
                        fh.write(b"".join(buf))
                    buf = []
                    self.wfile.write(b"250 OK queued\r\n")
                else:
                    buf.append(line)
                self.wfile.flush()
                continue
            cmd = line.decode("utf-8", "replace").strip()
            up = cmd.upper()
            if up.startswith("EHLO"):
                self.wfile.write(b"250-sink\r\n250-8BITMIME\r\n250-SIZE 10485760\r\n250 OK\r\n")
            elif up.startswith("HELO"):
                self.wfile.write(b"250 sink\r\n")
            elif up.startswith("MAIL FROM"):
                self.wfile.write(b"250 OK\r\n")
            elif up.startswith("RCPT TO"):
                self.wfile.write(b"250 OK\r\n")
            elif up.startswith("DATA"):
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                data_mode = True
            elif up.startswith("QUIT"):
                self.wfile.write(b"221 Bye\r\n")
                self.wfile.flush()
                break
            elif up.startswith("RSET") or up.startswith("NOOP"):
                self.wfile.write(b"250 OK\r\n")
            else:
                self.wfile.write(b"250 OK\r\n")
            self.wfile.flush()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 2525
    print(f"sink on 127.0.0.1:{port} -> {OUT}", flush=True)
    Server(("127.0.0.1", port), Handler).serve_forever()
