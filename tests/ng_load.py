#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NetGuard 服务端规模压测工具（内网验收可复用）。

模拟 N 台终端的真实流量构成：
  - Overlay 心跳   POST /api/clients/heartbeat（默认每 6s 一次 → 0.1667 req/s/台）
  - Guard 策略拉取 GET  /api/policy          （每 10s 一次 → 0.1000 req/s/台）
  - Service 策略拉取 GET  /api/policy         （每 30s 一次 → 0.0333 req/s/台）

用法：
  py ng_load.py --mode burst    --terminals 5000 --rounds 8 --concurrency 200      # 复现仓库既有基准（5000 心跳/轮）
  py ng_load.py --mode sustained --rps 1500 --duration 180 --concurrency 300       # 5000 台稳态混合流（约 1500 req/s）
  py ng_load.py --mode sustained --rps 1500 --duration 120 --close                 # 真实客户端语义（KeepAlive=false）

仅用标准库；对同一台服务端压测，输出吞吐 / P50 / P95 / P99 / 错误数 / 响应字节带宽。
"""
import argparse
import http.client
import json
import queue
import random
import statistics
import sys
import threading
import time

LOCK = threading.Lock()


def terminal(i):
    """第 i 台终端的身份与心跳体（对齐 WatermarkOverlay.cs 心跳构造）。"""
    device_id = "PC-LOAD-%05d" % i
    mac = "02:00:%02X:%02X:%02X:AA" % ((i // 65536) % 256, (i // 256) % 256, i % 256)
    ip = "10.%d.%d.%d" % (60 + i // 65536, (i // 254) % 254, i % 254 + 1)
    body = {
        "deviceId": device_id, "hostname": device_id, "ip": ip, "mac": mac,
        "username": "user%03d" % (i % 500), "status": "online", "os": "Windows",
        "osVersion": "Microsoft Windows NT 10.0.19045.0", "agentVersion": "3.0",
        "appliedRev": 3, "appliedHash": "load0000", "screenshotPolicy": "audit",
        "wdaEffective": True,
    }
    return device_id, json.dumps(body, separators=(",", ":")).encode("utf-8")


class Stats:
    def __init__(self):
        self.lat = []       # (t_end, kind, ok, ms, resp_bytes)
        self.start = time.time()

    def add(self, kind, ok, ms, resp_bytes):
        with LOCK:
            self.lat.append((kind, ok, ms, resp_bytes))

    def report(self, label, elapsed):
        with LOCK:
            rows = list(self.lat)
        total = len(rows)
        errs = [r for r in rows if not r[1]]
        lat_all = [r[2] for r in rows if r[1]]
        resp_bytes = sum(r[3] for r in rows)
        def pct(a, p):
            if not a:
                return 0.0
            a = sorted(a)
            return a[min(len(a) - 1, int(len(a) * p))]
        print("\n===== %s =====" % label)
        print("requests=%d  errors=%d  achieved=%.0f rps  elapsed=%.1fs" % (total, len(errs), total / elapsed if elapsed > 0 else 0, elapsed))
        if lat_all:
            print("latency ms: P50=%.1f  P95=%.1f  P99=%.1f  max=%.1f" % (pct(lat_all, .50), pct(lat_all, .95), pct(lat_all, .99), max(lat_all)))
        print("response bytes total=%.1f MB  avg=%.0f B/req  server-egress est=%.2f MB/s" % (resp_bytes / 1048576.0, resp_bytes / total if total else 0, resp_bytes / 1048576.0 / elapsed if elapsed > 0 else 0))
        for kind in ("heartbeat", "policy"):
            ks = [r[2] for r in rows if r[0] == kind and r[1]]
            ke = len([r for r in rows if r[0] == kind and not r[1]])
            if ks:
                print("  %-9s n=%-7d err=%-4d P50=%.1f P95=%.1f P99=%.1f max=%.1f" % (kind, len(ks), ke, pct(ks, .50), pct(ks, .95), pct(ks, .99), max(ks)))
        if errs[:5]:
            for r in errs[:5]:
                print("  sample-error: kind=%s" % r[0])
        return total, len(errs)


class Worker(threading.Thread):
    def __init__(self, host, port, tasks, stats, keep_alive, stop_flag):
        threading.Thread.__init__(self, daemon=True)
        self.host = host
        self.port = port
        self.tasks = tasks
        self.stats = stats
        self.keep_alive = keep_alive
        self.stop_flag = stop_flag

    def run(self):
        conn = None
        while not self.stop_flag.is_set():
            try:
                kind, body = self.tasks.get(timeout=0.5)
            except queue.Empty:
                continue
            if kind is None:
                break
            ms = resp_bytes = 0
            ok = False
            t0 = time.time()
            try:
                if conn is None:
                    conn = http.client.HTTPConnection(self.host, self.port, timeout=8)
                if kind == "heartbeat":
                    conn.request("POST", "/api/clients/heartbeat", body=body, headers={"Content-Type": "application/json; charset=utf-8"})
                else:
                    conn.request("GET", "/api/policy")
                r = conn.getresponse()
                data = r.read()
                resp_bytes = len(data)
                ok = (r.status == 200)
                if not self.keep_alive:
                    conn.close()
                    conn = None
            except Exception:
                ok = False
                try:
                    if conn:
                        conn.close()
                except Exception:
                    pass
                conn = None
            ms = (time.time() - t0) * 1000.0
            self.stats.add(kind, ok, ms, resp_bytes)
            self.tasks.task_done()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8888)
    ap.add_argument("--mode", choices=["burst", "sustained"], required=True)
    ap.add_argument("--terminals", type=int, default=5000)
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--rps", type=float, default=1500.0)
    ap.add_argument("--duration", type=float, default=180.0)
    ap.add_argument("--concurrency", type=int, default=200)
    ap.add_argument("--close", action="store_true", help="模拟真实客户端 KeepAlive=false（每请求新建连接）")
    a = ap.parse_args()

    bodies = [terminal(i)[1] for i in range(a.terminals)]
    tasks = queue.Queue()
    stats = Stats()
    stop_flag = threading.Event()
    keep_alive = not a.close
    workers = [Worker(a.host, a.port, tasks, stats, keep_alive, stop_flag) for _ in range(a.concurrency)]
    for w in workers:
        w.start()

    t0 = time.time()
    if a.mode == "burst":
        for rnd in range(a.rounds):
            rt = time.time()
            for i in range(a.terminals):
                tasks.put(("heartbeat", bodies[i % a.terminals]))
            tasks.join()  # burst 模式与仓库既有基准对齐：纯心跳 5000 次/轮
            print("round %d/%d: %d req in %.1fs -> %.0f rps" % (rnd + 1, a.rounds, a.terminals, time.time() - rt, a.terminals / max(1e-9, time.time() - rt)))
        elapsed = time.time() - t0
    else:
        # 稳态喂料: 心跳 55.6% / 策略拉取 44.4%（对应每台 6s/10s/30s 三路）
        rnd = random.Random(42)
        sent = 0
        period = 0.05
        per_period = a.rps * period
        frac = 0.0
        while time.time() - t0 < a.duration:
            frac += per_period
            n = int(frac)
            frac -= n
            for _ in range(n):
                i = rnd.randrange(a.terminals)
                if rnd.random() < 0.556:
                    tasks.put(("heartbeat", bodies[i]))
                else:
                    tasks.put(("policy", None))
                sent += 1
            time.sleep(period)
        tasks.join()
        elapsed = time.time() - t0

    stop_flag.set()
    total, errs = stats.report("%s mode=%s terminals=%d conc=%d keepalive=%s" % (a.mode, a.mode, a.terminals, a.concurrency, keep_alive), elapsed)
    for w in workers:
        w.join(timeout=2)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
