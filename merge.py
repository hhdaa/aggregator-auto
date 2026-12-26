import base64, json, os, signal, socket, subprocess, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    "https://raw.githubusercontent.com/free18/v2ray/refs/heads/main/v.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt",
    "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
]
PREFIXES = ("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")

def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")

nodes, seen = [], set()
for url in SOURCES:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        raw = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore").strip()
    except Exception as e:
        print("skip", url, e); continue
    text = raw
    if "://" not in raw[:200]:
        try: text = b64d(raw)
        except Exception: pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(PREFIXES) and line not in seen:
            seen.add(line); nodes.append(line)
print("merged", len(nodes))

def host_port(link):
    try:
        if link.startswith("vmess://"):
            cfg = json.loads(b64d(link[8:]))
            return cfg.get("add"), int(cfg.get("port", 0))
        u = urllib.parse.urlparse(link)
        if u.hostname and u.port:
            return u.hostname, u.port
        if link.startswith("ss://"):
            body = link[5:].split("#")[0]
            if "@" not in body:
                body = b64d(body)
            hostport = body.rsplit("@", 1)[-1]
            host, port = hostport.rsplit(":", 1)
            return host, int(port)
    except Exception:
        return None, None
    return None, None

def test(link):
    host, port = host_port(link)
    if not host or not port:
        return None
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=2.5):
            return (int((time.time() - start) * 1000), link)
    except Exception:
        return None

with ThreadPoolExecutor(max_workers=200) as ex:
    results = [r for r in ex.map(test, nodes) if r]
print("alive", len(results))
import ipaddress
CF = [ipaddress.ip_network(c) for c in ["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20","197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"]]
ASIA = ("JP", "SG", "HK", "TW", "KR", "日本", "新加坡", "香港", "台湾", "韩国", "东京", "大阪")
def score(item):
    ms, link = item
    host, _ = host_port(link)
    try:
        if any(ipaddress.ip_address(host) in n for n in CF):
            return -1000
    except Exception:
        pass
    s = 0
    name = urllib.parse.unquote(link)
    if any(k in name for k in ASIA): s += 50
    if link.startswith("ss://"): return -1000
    if link.startswith(("trojan://", "vless://")): s += 20
    if "reality" in link: s += 20
    if link.startswith("hysteria2://"): s += 10
    s -= min(ms, 2000) / 100
    return s
results = [r for r in results if score(r) > -1000]
results.sort(key=score, reverse=True)
def outbound(link, tag):
    try:
        if link.startswith("vmess://"):
            c = json.loads(b64d(link[8:]))
            o = {"type": "vmess", "tag": tag, "server": c["add"], "server_port": int(c["port"]),
                 "uuid": c["id"], "security": c.get("scy") or "auto", "alter_id": int(c.get("aid", 0) or 0)}
            if c.get("tls") == "tls":
                o["tls"] = {"enabled": True, "server_name": c.get("sni") or c.get("host") or c["add"]}
            if c.get("net") == "ws":
                o["transport"] = {"type": "ws", "path": c.get("path") or "/",
                                  "headers": {"Host": c.get("host") or c["add"]}}
            return o
        u = urllib.parse.urlparse(link)
        qs = urllib.parse.parse_qs(u.query)
        proto = link.split("://")[0]
        if proto in ("vless", "trojan"):
            o = {"type": proto, "tag": tag, "server": u.hostname, "server_port": u.port}
            if proto == "vless":
                o["uuid"] = urllib.parse.unquote(u.username)
                if (qs.get("flow") or [""])[0]:
                    o["flow"] = qs["flow"][0].replace("xtls-rprx-vision-udp443", "xtls-rprx-vision")
            else:
                o["password"] = urllib.parse.unquote(u.username)
            sec = (qs.get("security") or [""])[0]
            if sec in ("tls", "reality") or proto == "trojan":
                tls = {"enabled": True, "server_name": (qs.get("sni") or [u.hostname])[0]}
                if sec == "reality":
                    tls["reality"] = {"enabled": True, "public_key": (qs.get("pbk") or [""])[0],
                                      "short_id": (qs.get("sid") or [""])[0]}
                    tls["utls"] = {"enabled": True, "fingerprint": (qs.get("fp") or ["chrome"])[0]}
                o["tls"] = tls
            t = (qs.get("type") or [""])[0]
            if t == "ws":
                o["transport"] = {"type": "ws", "path": (qs.get("path") or ["/"])[0],
                                  "headers": {"Host": (qs.get("host") or [u.hostname])[0]}}
            elif t == "grpc":
                o["transport"] = {"type": "grpc", "service_name": (qs.get("serviceName") or [""])[0]}
            return o
        if proto in ("hysteria2", "hy2"):
            return {"type": "hysteria2", "tag": tag, "server": u.hostname, "server_port": u.port,
                    "password": urllib.parse.unquote(u.username),
                    "tls": {"enabled": True, "server_name": (qs.get("sni") or [u.hostname])[0],
                            "insecure": (qs.get("insecure") or ["0"])[0] == "1"}}
    except Exception:
        return None
    return None

def real_test(links, binary="./sing-box"):
    cands = []
    for i, link in enumerate(links):
        o = outbound(link, f"out-{i}")
        if o:
            cands.append((i, link, o))
    if not cands:
        return []
    inbounds, outbounds, rules = [], [], []
    for idx, (i, link, o) in enumerate(cands):
        port = 21000 + idx
        inbounds.append({"type": "socks", "tag": f"in-{idx}", "listen": "127.0.0.1", "listen_port": port})
        outbounds.append(o)
        rules.append({"inbound": [f"in-{idx}"], "outbound": o["tag"]})
    cfg = {"log": {"level": "info", "output": "/tmp/sb.log"}, "inbounds": inbounds, "outbounds": outbounds,
           "route": {"rules": rules, "final": outbounds[0]["tag"]}}
    with open("/tmp/sb-test.json", "w") as f:
        json.dump(cfg, f)
    errf = open("/tmp/sb-err.log", "w")
    proc = subprocess.Popen([binary, "run", "-c", "/tmp/sb-test.json"],
                            stdout=errf, stderr=errf)
    time.sleep(3)
    def check(idx_link):
        idx, link = idx_link
        port = 21000 + idx
        start = time.time()
        try:
            env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                                "--socks5-hostname", f"127.0.0.1:{port}",
                                "--max-time", "8", "http://www.gstatic.com/generate_204"],
                               capture_output=True, text=True, timeout=12, env=env)
            if r.stdout.strip() == "204":
                return (int((time.time() - start) * 1000), link)
        except Exception:
            pass
        return None
    try:
        with ThreadPoolExecutor(max_workers=40) as ex:
            results = [r for r in ex.map(check, [(i, c[1]) for i, c in enumerate(cands)]) if r]
    finally:
        proc.send_signal(signal.SIGTERM)
    results.sort()
    if not results:
        try:
            print("sing-box log tail:")
            print("\n".join(open("/tmp/sb-err.log").read().splitlines()[-15:]))
        except Exception as e:
            print("no sb log", e, "proc poll", proc.poll())
    return results



candidates = [link for _, link in results[:160]]
alive = candidates[:80]
if os.path.exists("./sing-box"):
    try:
        passed = real_test(candidates, "./sing-box")
        print("real-test passed", len(passed))
        if len(passed) >= 10:
            rank = {link: i for i, link in enumerate(candidates)}
            passed.sort(key=lambda x: rank[x[1]] + x[0] / 50)
            alive = [link for _, link in passed[:60]]
    except Exception as e:
        print("real-test error", e)
assert len(alive) >= 10, "too few alive nodes"

os.makedirs("subscriptions", exist_ok=True)
with open("subscriptions/v2ray.txt", "w") as f:
    f.write(base64.b64encode("\n".join(alive).encode()).decode())

# --- build clash.yaml from alive nodes ---
def q(s):
    return "'" + str(s).replace("'", "''") + "'"

proxies, names = [], []
used = {}
for i, link in enumerate(alive):
    try:
        if link.startswith("vmess://"):
            c = json.loads(b64d(link[8:]))
            name = c.get("ps") or f"node-{i+1}"
            entry = {"name": name, "type": "vmess", "server": c["add"], "port": int(c["port"]),
                     "uuid": c["id"], "alterId": int(c.get("aid", 0) or 0), "cipher": c.get("scy") or "auto"}
            if c.get("tls") == "tls":
                entry["tls"] = True
                if c.get("sni"): entry["servername"] = c["sni"]
            if c.get("net") == "ws":
                entry["network"] = "ws"
                entry["ws-opts"] = {"path": c.get("path") or "/",
                                     "headers": {"Host": c.get("host") or c["add"]}}
        elif link.startswith(("vless://", "trojan://")):
            u = urllib.parse.urlparse(link)
            qs = urllib.parse.parse_qs(u.query)
            name = urllib.parse.unquote(u.fragment) or f"node-{i+1}"
            entry = {"name": name, "type": link.split("://")[0], "server": u.hostname,
                     "port": u.port, "udp": True}
            if entry["type"] == "vless":
                entry["uuid"] = urllib.parse.unquote(u.username)
            else:
                entry["password"] = urllib.parse.unquote(u.username)
            sec = (qs.get("security") or [""])[0]
            if sec in ("tls", "reality"):
                entry["tls"] = True
                sni = (qs.get("sni") or [""])[0]
                if sni: entry["servername"] = sni
            if sec == "reality":
                entry["reality-opts"] = {"public-key": (qs.get("pbk") or [""])[0],
                                          "short-id": (qs.get("sid") or [""])[0]}
            flow = (qs.get("flow") or [""])[0]
            if flow: entry["flow"] = flow
            if (qs.get("type") or [""])[0] == "ws":
                entry["network"] = "ws"
                entry["ws-opts"] = {"path": (qs.get("path") or ["/"])[0],
                                     "headers": {"Host": (qs.get("host") or [u.hostname])[0]}}
        elif link.startswith("ss://"):
            body, _, frag = link[5:].partition("#")
            name = urllib.parse.unquote(frag) or f"node-{i+1}"
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
                try: userinfo = b64d(userinfo)
                except Exception: pass
            else:
                decoded = b64d(body)
                userinfo, hostport = decoded.rsplit("@", 1)
            cipher, password = userinfo.split(":", 1)
            host, port = hostport.rsplit(":", 1)
            entry = {"name": name, "type": "ss", "server": host, "port": int(port),
                     "cipher": cipher, "password": password, "udp": True}
        else:
            continue
    except Exception as e:
        print("clash skip", e); continue
    base = entry["name"]
    if base in used:
        used[base] += 1
        entry["name"] = f"{base} #{used[base]}"
    else:
        used[base] = 1
    proxies.append(entry); names.append(entry["name"])

print("clash proxies", len(proxies))
lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: info", "proxies:"]
for p in proxies:
    items = list(p.items())
    lines.append(f"  - name: {q(items[0][1])}")
    for k, v in items[1:]:
        if isinstance(v, dict):
            lines.append(f"    {k}:")
            for kk, vv in v.items():
                if isinstance(vv, dict):
                    lines.append(f"      {kk}:")
                    for kkk, vvv in vv.items():
                        lines.append(f"        {kkk}: {q(vvv)}")
                else:
                    lines.append(f"      {kk}: {q(vv)}")
        elif isinstance(v, bool):
            lines.append(f"    {k}: {'true' if v else 'false'}")
        elif isinstance(v, int):
            lines.append(f"    {k}: {v}")
        else:
            lines.append(f"    {k}: {q(v)}")
lines += ["proxy-groups:",
          "  - name: 节点选择", "    type: select", "    proxies:", "      - 自动测速"]
lines += [f"      - {q(n)}" for n in names]
lines += ["  - name: 自动测速", "    type: url-test",
          "    url: http://www.gstatic.com/generate_204", "    interval: 300", "    proxies:"]
lines += [f"      - {q(n)}" for n in names]
lines += ["rules:", "  - MATCH,节点选择", ""]
with open("subscriptions/clash.yaml", "w") as f:
    f.write("\n".join(lines))
print("done")
