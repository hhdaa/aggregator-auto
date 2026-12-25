import base64, json, os, socket, time, urllib.parse, urllib.request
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
alive = [link for _, link in results[:80]]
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
