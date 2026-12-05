#!/usr/bin/env bash
#
# API demo for the campus print proxy DNS system.
#
# Usage:
#   ./scripts/demo.sh curl      # walk through the API against an already running stack
#                               # (default; PROXY_URL can override, e.g. http://localhost:8080)
#   ./scripts/demo.sh docker    # docker compose up --build, wait healthy, then curl walkthrough
#   ./scripts/demo.sh ptr       # start compose (if docker) or use running stack, then
#                               # REAL UDP PTR ownership demo (shared IPv4, delayed
#                               # replies, ownership change mid-queue, release,
#                               # restore-A-without-PTR, NXDOMAIN)
#   ./scripts/demo.sh selftest  # run scripts/selftest.py (boots its own local processes)
#
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-curl}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:8080}"
TMPDIR_RUN="$(mktemp -d -t pp-demo-XXXXXX)"
trap 'rm -rf "$TMPDIR_RUN"' EXIT

c() { curl -sS --max-time 30 "$@"; }
pp() { python3 -m json.tool 2>/dev/null || cat; }
step() { printf '\n\033[1;36m━━ %s ━━\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m%s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m%s\033[0m\n' "$*"; }

wait_proxy() {
  local url="$1" i
  for i in $(seq 1 60); do
    if c --max-time 3 "$url/healthz" >/dev/null 2>&1; then ok "proxy healthy at $url"; return 0; fi
    sleep 1
  done
  echo "proxy did not become healthy at $url" >&2
  return 1
}

walkthrough() {
  local base="$1"
  step "0. 健康检查"
  c "$base/healthz" | pp

  step "1. 初始化演示区（经代理透传到权威端，含延迟配置）"
  c -X PUT "$base/admin/auth/domains/print.campus.local" \
    -H 'Content-Type: application/json' \
    -d '{"addresses":["10.20.0.11","10.20.0.12"],"ttl":30,"delay":0}' | pp
  c -X PUT "$base/admin/auth/domains/late.refresh.campus.local" \
    -H 'Content-Type: application/json' \
    -d '{"addresses":["10.30.0.7"],"ttl":1,"delay":1.2}' | pp
  c -X PUT "$base/admin/auth/domains/revoke.inflight.campus.local" \
    -H 'Content-Type: application/json' \
    -d '{"addresses":["10.50.0.31"],"ttl":60,"delay":2.2}' | pp

  step "2. 正常查址（期望 source=authoritative，两条 A）"
  c "$base/v1/a/print.campus.local?timeout=2" | pp

  step "3. 立即再查（TTL 未过，期望 source=cache，无权威查询）"
  c "$base/v1/a/print.campus.local?timeout=2" | pp

  step "4. 超时回退 + 晚到刷新（late.refresh：TTL=1，权威延迟=1.2s）"
  warn "预置查询（等待权威 1.2s）..."
  c "$base/v1/a/late.refresh.campus.local?timeout=3" | pp
  sleep 1.3
  warn "以 0.4s 超时查询 -> 期望 stale_fallback（过期约 0.7s ≤ 30s）"
  c "$base/v1/a/late.refresh.campus.local?timeout=0.4" | pp
  warn "等待晚到有效回包刷新缓存（轮询计数，JSON 解析）..."
  for _ in $(seq 1 30); do
    c "$base/admin/cache" > "$TMPDIR_RUN/cache.json"
    if python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if d.get("stats",{}).get("late_cache_refreshes",0) >= 1 else 1)' \
         "$TMPDIR_RUN/cache.json" 2>/dev/null; then break; fi
    sleep 0.1
  done
  c "$base/admin/cache" | pp
  warn "再查一次 -> 期望 source=cache（晚到回包已刷新）"
  c "$base/v1/a/late.refresh.campus.local?timeout=2" | pp

  step "5. 撤名时仍有回包在途（核心围栏场景）"
  c -X DELETE "$base/admin/cache/revoke.inflight.campus.local" >/dev/null
  warn "t=0：发起 timeout=0.8s 查询（权威 2.2s 后才回旧地址 10.50.0.31）"
  c "$base/v1/a/revoke.inflight.campus.local?timeout=0.8" > "$TMPDIR_RUN/q.json" &
  local qpid=$!
  sleep 0.4
  warn "t≈0.4s：撤名确认（协同撤名 -> 权威撤名 + 代理纪元围栏 + 清缓存）"
  c -X POST "$base/admin/revoke/revoke.inflight.campus.local" | pp
  wait "$qpid"
  warn "原 0.8s 调用的返回（期望 result=timeout、answers 为空）："
  pp < "$TMPDIR_RUN/q.json"
  warn "等待 2.3s 让旧地址回包到达 -> 应被围栏丢弃，缓存无该域，fenced_drops 增加"
  sleep 2.3
  c "$base/admin/cache" | pp
  warn "把该域延迟清零后新查询 -> 期望 NXDOMAIN"
  c -X POST "$base/admin/auth/delay" -H 'Content-Type: application/json' \
    -d '{"domain":"revoke.inflight.campus.local","seconds":0}' | pp
  c "$base/v1/a/revoke.inflight.campus.local?timeout=2" | pp

  step "6. 缓存与计数总览"
  c "$base/admin/cache" | pp
  c "$base/admin/auth/state" | pp

  ok "curl 演示完成。也可打开浏览器访问 $base/demo 使用交互式页面。"
}

# --------------------------------------------------------------- PTR demo
# Sends genuine UDP PTR queries at the authoritative DNS port (host-mapped
# 15353 in Compose, or AUTH_DNS_PORT for a local stack) while driving ownership
# changes through the proxy admin API on 8080.
ptr_demo() {
  local proxy="$1" dns_port="$2"
  step "0. 健康检查"
  c "$proxy/healthz" | pp

  step "1. 播种共用地址 10.70.0.12 的三个发布域名"
  c -X PUT "$proxy/admin/auth/domains/printer-a.campus.local" -H 'Content-Type: application/json' \
    -d '{"addresses":["10.70.0.11","10.70.0.12"],"ttl":30,"delay":0}' | pp
  c -X PUT "$proxy/admin/auth/domains/printer-b.campus.local" -H 'Content-Type: application/json' \
    -d '{"addresses":["10.70.0.12"],"ttl":30,"delay":0}' | pp
  c -X PUT "$proxy/admin/auth/domains/press.room.campus.local" -H 'Content-Type: application/json' \
    -d '{"addresses":["10.70.0.12"],"ttl":30,"delay":0}' | pp
  c -X DELETE "$proxy/admin/ptr/10.70.0.12" >/dev/null
  warn "无归属时 PTR 查询（应 NXDOMAIN）："
  dig -t PTR 10.70.0.12 @127.0.0.1 -p "$dns_port" +short +notcp 2>/dev/null \
    || python3 -c 'import sys; print("dig 不可用，改用 /v1/ptr")' >&2
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp

  step "2. 从三个发布者中指定唯一 PTR 目标 printer-b"
  c -X PUT "$proxy/admin/ptr/10.70.0.12" -H 'Content-Type: application/json' \
    -d '{"domain":"printer-b.campus.local"}' | pp
  warn "真实 UDP PTR 查询（字面 IP 与 in-addr.arpa 两种 QNAME）："
  dig -t PTR 10.70.0.12 @127.0.0.1 -p "$dns_port" +short +notcp 2>/dev/null || true
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp
  c "$proxy/v1/ptr/10.70.0.12?timeout=2&reverse=true" | pp

  step "3. 指定失败（域名不发布该地址 / 不存在）应保留原归属"
  c -X PUT "$proxy/admin/ptr/10.70.0.12" -H 'Content-Type: application/json' \
    -d '{"domain":"late.refresh.campus.local"}' | pp
  warn "上面应返回 409，再次查询归属："
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp

  step "4. 延迟期间换归属：排队的旧 PTR 仍按发送时归属答复"
  # printer-a publishes 10.70.0.11, so it can be that address's PTR owner.
  c -X PUT "$proxy/admin/ptr/10.70.0.11" -H 'Content-Type: application/json' \
    -d '{"domain":"printer-a.campus.local"}' >/dev/null
  c -X POST "$proxy/admin/ptr/10.70.0.12/delay" -H 'Content-Type: application/json' \
    -d '{"seconds":1.5}' | pp
  ( c "$proxy/v1/ptr/10.70.0.12?timeout=4" > "$TMPDIR_RUN/queued.json" ) &
  local qpid=$!
  sleep 0.4
  warn "排队中（queued_replies 应 ≥1）；期间换归属并验证其他地址 PTR / A 查询照常："
  c "$proxy/admin/ptr" | pp
  c "$proxy/v1/ptr/10.70.0.11?timeout=2" | pp
  c "$proxy/v1/a/printer-a.campus.local?timeout=2" | pp
  c -X PUT "$proxy/admin/ptr/10.70.0.12" -H 'Content-Type: application/json' \
    -d '{"domain":"printer-a.campus.local"}' | pp
  wait "$qpid"
  warn "排队旧查询的答复（应为 printer-b）："
  pp < "$TMPDIR_RUN/queued.json"
  c -X POST "$proxy/admin/ptr/10.70.0.12/delay" -H 'Content-Type: application/json' \
    -d '{"seconds":0}' >/dev/null
  warn "延迟清零后的新查询（应为 printer-a）："
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp

  step "5. 从归属域名移除该地址 -> PTR 解除；恢复 A 记录不会自动恢复"
  c -X PUT "$proxy/admin/auth/domains/printer-a.campus.local" -H 'Content-Type: application/json' \
    -d '{"addresses":["10.70.0.11"],"ttl":30}' | pp
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp
  c -X PUT "$proxy/admin/auth/domains/printer-a.campus.local" -H 'Content-Type: application/json' \
    -d '{"addresses":["10.70.0.11","10.70.0.12"],"ttl":30}' | pp
  warn "恢复 A 记录后 PTR 仍无归属（需重新指定）："
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp
  c -X PUT "$proxy/admin/ptr/10.70.0.12" -H 'Content-Type: application/json' \
    -d '{"domain":"printer-a.campus.local"}' | pp
  warn "重新指定后："
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp

  step "6. 撤名归属域名 -> PTR 解除"
  c -X POST "$proxy/admin/revoke/printer-a.campus.local" | pp
  c "$proxy/v1/ptr/10.70.0.12?timeout=2" | pp
  c "$proxy/v1/ptr/10.70.0.11?timeout=2" | pp

  ok "PTR 演示完成（真实 UDP 查询由服务端发出）。"
}

case "$MODE" in
  curl)
    wait_proxy "$PROXY_URL"
    walkthrough "$PROXY_URL"
    ;;
  docker)
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker not found in PATH; use './scripts/demo.sh curl' after starting the stack" >&2
      exit 1
    fi
    cd "$ROOT"
    docker compose up -d --build
    wait_proxy "http://127.0.0.1:8080"
    walkthrough "http://127.0.0.1:8080"
    ;;
  ptr)
    DNS_PORT="${AUTH_DNS_PORT_HOST:-${AUTH_DNS_PORT:-15353}}"
    if command -v docker >/dev/null 2>&1; then
      cd "$ROOT"
      docker compose up -d --build
      wait_proxy "$PROXY_URL" || exit 1
    else
      warn "未找到 docker；假定已有本机栈在运行，权威 UDP 端口 ${DNS_PORT}（可用 AUTH_DNS_PORT_HOST 覆盖）"
      wait_proxy "$PROXY_URL"
    fi
    ptr_demo "$PROXY_URL" "$DNS_PORT"
    ;;
  selftest)
    PYTHON_BIN="${PYTHON:-python3}"
    cd "$ROOT"
    exec "$PYTHON_BIN" scripts/selftest.py
    ;;
  *)
    echo "unknown mode: $MODE (expected curl|docker|selftest)" >&2
    exit 2
    ;;
esac
