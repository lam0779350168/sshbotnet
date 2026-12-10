#!/usr/bin/env bash
# Dung lab 3 bot + 1 victim bang Docker (moi container 1 IP rieng trong k3net).
# Dung khi khong co VirtualBox/VM: y het ve mat SSH + raw socket.
#   ./tools/docker_lab.sh up      # build image + tao 4 container
#   ./tools/docker_lab.sh down    # xoa het
set -euo pipefail

NET=k3net
SUBNET=172.30.0.0/24
IMAGE=k3bot
PASS='BotLab!2026'

case "${1:-up}" in
up)
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create --subnet "$SUBNET" "$NET" >/dev/null
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    TMP=$(mktemp -d)
    cat > "$TMP/Dockerfile" <<DOCKER
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \\
      openssh-server iproute2 iputils-ping procps gcc libc6-dev python3 \\
      hping3 net-tools curl ca-certificates tcpdump \\
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /run/sshd && echo 'root:$PASS' | chpasswd \\
    && printf 'PermitRootLogin yes\nPasswordAuthentication yes\nUsePAM no\nMaxStartups 1000:30:4000\nMaxAuthTries 100\n' >> /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd","-D"]
DOCKER
    docker build -q -t "$IMAGE" "$TMP"
    rm -rf "$TMP"
  fi
  for n in 1 2 3; do
    docker rm -f "k3-bot$n" >/dev/null 2>&1 || true
    docker run -d --name "k3-bot$n" --network "$NET" --ip "172.30.0.1$n" \
      --hostname "bot$n" "$IMAGE" >/dev/null
  done
  docker rm -f k3-victim >/dev/null 2>&1 || true
  docker run -d --name k3-victim --network "$NET" --ip 172.30.0.100 \
    --hostname victim "$IMAGE" sleep infinity >/dev/null
  sleep 3
  docker ps --format 'table {{.Names}}\t{{.Status}}' | grep k3
  echo "[+] bots: 172.30.0.11-13 (root/$PASS), victim: 172.30.0.100"
  ;;
down)
  for n in 1 2 3; do docker rm -f "k3-bot$n" >/dev/null 2>&1 || true; done
  docker rm -f k3-victim >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  echo "[+] da xoa lab"
  ;;
*) echo "usage: $0 [up|down]"; exit 2 ;;
esac
