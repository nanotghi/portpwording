# -*- coding: utf-8 -*-
"""
마인크래프트 포트 도우미 (웹 화면 버전)
- 공유기 관리 페이지에 들어가지 않고 버튼으로 포트 열기/닫기
- 이중 NAT(공유기 2개) 감지, 윈도우 방화벽 허용, 외부 접속 테스트
- 파이썬 기본 라이브러리만 사용 (추가 설치 필요 없음)
"""
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape


APP_NAME = "마인크래프트 포트 도우미"
SSDP_ADDR = ("239.255.255.250", 1900)

PRESETS = {
    "Java 에디션 (25565 / TCP)": (25565, "TCP"),
    "베드락 에디션 (19132 / UDP)": (19132, "UDP"),
    "직접 입력": (None, None),
}

# 공유기(LAN)와 통신할 때 시스템 프록시를 타지 않도록
_lan = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class UPnPError(Exception):
    def __init__(self, code, desc):
        super().__init__(f"{code} {desc}")
        self.code = str(code)
        self.desc = desc


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def base_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


CONFIG_PATH = os.path.join(base_dir(), "port_helper_settings.json")


# ---------------------------------------------------------------- 네트워크
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # 실제로 패킷을 보내지 않음, 경로만 확인
        return s.getsockname()[0]
    finally:
        s.close()


def ssdp_discover(local_ip, timeout=3.0):
    targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    try:
        sock.bind((local_ip, 0))
    except OSError:
        pass
    locations = []
    try:
        for _ in range(2):
            for st in targets:
                msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                       'MAN: "ssdp:discover"\r\nMX: 2\r\nST: %s\r\n\r\n' % st)
                sock.sendto(msg.encode(), SSDP_ADDR)
        end = time.time() + timeout
        while True:
            left = end - time.time()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                data, _ = sock.recvfrom(65507)
            except (socket.timeout, OSError):
                break
            m = re.search(r"^location:\s*(\S+)", data.decode(errors="ignore"), re.I | re.M)
            if m and m.group(1) not in locations:
                locations.append(m.group(1))
    finally:
        sock.close()
    return locations


def find_wan_service(location):
    xml = _lan.open(location, timeout=4).read()
    root = ET.fromstring(xml)
    base = location
    friendly = ""
    for el in root.iter():
        name = _local(el.tag)
        if name == "URLBase" and el.text and el.text.strip():
            base = el.text.strip()
        elif name == "friendlyName" and not friendly and el.text:
            friendly = el.text.strip()
    found = []
    for el in root.iter():
        if _local(el.tag) != "service":
            continue
        st = ctrl = None
        for c in el:
            if _local(c.tag) == "serviceType":
                st = (c.text or "").strip()
            elif _local(c.tag) == "controlURL":
                ctrl = (c.text or "").strip()
        if st and ctrl and ("WANIPConnection" in st or "WANPPPConnection" in st):
            found.append((urllib.parse.urljoin(base, ctrl), st))
    found.sort(key=lambda x: 0 if "WANIPConnection" in x[1] else 1)
    return found, friendly


def soap_call(url, service, action, args=()):
    body = "".join(f"<{k}>{xml_escape(str(v))}</{k}>" for k, v in args)
    env = ('<?xml version="1.0"?>'
           '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
           's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
           f'<u:{action} xmlns:u="{service}">{body}</u:{action}>'
           '</s:Body></s:Envelope>')
    req = urllib.request.Request(url, data=env.encode("utf-8"), headers={
        "Content-Type": 'text/xml; charset="utf-8"',
        "SOAPAction": f'"{service}#{action}"',
    })
    try:
        data = _lan.open(req, timeout=6).read()
    except urllib.error.HTTPError as e:
        data = e.read()
        code, desc = str(e.code), e.reason
        try:
            for el in ET.fromstring(data).iter():
                if _local(el.tag) == "errorCode":
                    code = (el.text or "").strip()
                elif _local(el.tag) == "errorDescription":
                    desc = (el.text or "").strip()
        except ET.ParseError:
            pass
        raise UPnPError(code, desc)
    result = {}
    for el in ET.fromstring(data).iter():
        if _local(el.tag) == action + "Response":
            for c in el:
                result[_local(c.tag)] = (c.text or "").strip()
    return result


class Gateway:
    def __init__(self, url, service, name):
        self.url, self.service, self.name = url, service, name

    def external_ip(self):
        return soap_call(self.url, self.service, "GetExternalIPAddress").get("NewExternalIPAddress", "")

    def add(self, ext_port, proto, int_port, client, desc):
        args = lambda lease: [
            ("NewRemoteHost", ""), ("NewExternalPort", ext_port), ("NewProtocol", proto),
            ("NewInternalPort", int_port), ("NewInternalClient", client), ("NewEnabled", 1),
            ("NewPortMappingDescription", desc), ("NewLeaseDuration", lease)]
        try:
            soap_call(self.url, self.service, "AddPortMapping", args(0))  # 0 = 영구
        except UPnPError as e:
            if e.code == "718":
                raise
            # 일부 공유기는 영구 등록을 거부 → 7일짜리로 재시도
            soap_call(self.url, self.service, "AddPortMapping", args(604800))

    def delete(self, ext_port, proto):
        soap_call(self.url, self.service, "DeletePortMapping", [
            ("NewRemoteHost", ""), ("NewExternalPort", ext_port), ("NewProtocol", proto)])

    def list(self):
        items = []
        for i in range(256):
            try:
                r = soap_call(self.url, self.service, "GetGenericPortMappingEntry",
                              [("NewPortMappingIndex", i)])
            except (UPnPError, OSError):
                break
            items.append(r)
        return items


def discover_gateway(local_ip):
    locations = ssdp_discover(local_ip)
    for loc in locations:
        try:
            services, name = find_wan_service(loc)
        except Exception:
            continue
        for url, st in services:
            gw = Gateway(url, st, name or urllib.parse.urlparse(loc).hostname)
            try:
                gw.external_ip()  # 실제로 응답하는 서비스인지 확인
                return gw
            except Exception:
                continue
    return None


def fetch_public_ip():
    req = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": "MCPortHelper"})
    return urllib.request.urlopen(req, timeout=6).read().decode().strip()


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return True


def check_server_external(ip, port, bedrock):
    path = "bedrock/3" if bedrock else "3"
    req = urllib.request.Request(f"https://api.mcsrvstat.us/{path}/{ip}:{port}",
                                 headers={"User-Agent": "MCPortHelper"})
    return json.loads(urllib.request.urlopen(req, timeout=15).read().decode())


def local_server_running(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- 웹 화면 서버
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = secrets.token_hex(16)
STATE = {"gw": None, "local_ip": "", "public_ip": "", "wan": "", "router": "", "warn": "",
         "last_ping": time.time()}
LOCK = threading.Lock()


def load_cfg():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"preset": "java", "port": 25565, "proto": "TCP"}


def save_cfg(cfg):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
    except Exception:
        pass


def protos_of(p):
    return ["TCP", "UDP"] if p == "TCP+UDP" else [p]


def status():
    return {k: STATE[k] for k in ("local_ip", "public_ip", "wan", "router", "warn")} | {
        "found": STATE["gw"] is not None}


def api_discover(_):
    logs = []
    try:
        STATE["local_ip"] = get_local_ip()
    except OSError:
        STATE["local_ip"] = "알 수 없음"
    try:
        STATE["public_ip"] = fetch_public_ip()
    except Exception:
        STATE["public_ip"] = ""
        logs.append(("bad", "공인 IP 확인 실패 (인터넷 연결을 확인해 주세요)"))
    gw = discover_gateway(STATE["local_ip"])
    STATE["gw"], STATE["wan"], STATE["warn"] = gw, "", ""
    if not gw:
        STATE["router"] = ""
        STATE["warn"] = ("UPnP 공유기를 찾지 못했어요. 공유기 관리 페이지에서 UPnP를 켜 주세요. "
                         "(ipTIME: 고급 설정 → 특수기능 → UPnP 설정)")
        logs.append(("bad", "UPnP 공유기를 찾지 못했습니다."))
        return {"status": status(), "logs": logs}
    STATE["router"] = gw.name
    try:
        STATE["wan"] = gw.external_ip()
    except Exception as e:
        logs.append(("bad", f"공유기 외부 IP 조회 실패: {e}"))
    wan, pub = STATE["wan"], STATE["public_ip"]
    if wan and is_private(wan):
        STATE["warn"] = (f"이중 NAT 상태예요. 이 공유기의 외부 IP({wan})가 사설 IP라서 위에 공유기가 하나 더 있어요. "
                         "여기서 포트를 열어도 밖에서는 접속이 안 될 수 있어요. 윗단 공유기를 브리지 모드로 바꾸거나, "
                         "윗단에서도 같은 포트를 이 공유기 IP로 넘겨야 해요.")
    elif wan and pub and wan != pub:
        STATE["warn"] = (f"공유기 외부 IP({wan})와 실제 공인 IP({pub})가 달라요. 통신사 쪽 NAT 뒤에 있을 수 있어 "
                         "포트포워딩만으로는 접속이 안 될 수 있어요.")
    logs.append(("ok", f"공유기 발견: {gw.name}"))
    return {"status": status(), "logs": logs}


def need_gw():
    if not STATE["gw"]:
        raise ValueError("UPnP 공유기를 찾지 못했어요. 공유기에서 UPnP를 켠 뒤 '다시 찾기'를 눌러 주세요.")
    return STATE["gw"]


def get_port(body):
    p = int(body.get("port", 0))
    if not 1 <= p <= 65535:
        raise ValueError("포트는 1~65535 사이 숫자로 입력해 주세요.")
    return p


def api_open(body):
    gw, port = need_gw(), get_port(body)
    save_cfg({"preset": body.get("preset"), "port": port, "proto": body.get("proto")})
    logs = []
    for proto in protos_of(body.get("proto", "TCP")):
        try:
            gw.add(port, proto, port, STATE["local_ip"], f"Minecraft {proto} {port}")
            logs.append(("ok", f"{port}/{proto} 포트를 {STATE['local_ip']}(으)로 열었습니다."))
        except UPnPError as e:
            msg = ("이미 다른 PC가 이 포트를 쓰고 있어요. 목록에서 지운 뒤 다시 시도하세요."
                   if e.code == "718" else str(e))
            logs.append(("bad", f"{port}/{proto} 열기 실패: {msg}"))
        except Exception as e:
            logs.append(("bad", f"{port}/{proto} 열기 실패: {e}"))
    return {"logs": logs}


def api_close(body):
    gw, port = need_gw(), get_port(body)
    logs = []
    for proto in protos_of(body.get("proto", "TCP")):
        try:
            gw.delete(port, proto)
            logs.append(("ok", f"{port}/{proto} 포트를 닫았습니다."))
        except Exception as e:
            logs.append(("bad", f"{port}/{proto} 닫기 실패: {e}"))
    return {"logs": logs}


def api_list(_):
    if not STATE["gw"]:
        return {"items": []}
    return {"items": [{"ext": i.get("NewExternalPort", ""), "proto": i.get("NewProtocol", ""),
                       "client": i.get("NewInternalClient", ""), "int": i.get("NewInternalPort", ""),
                       "desc": i.get("NewPortMappingDescription", "")} for i in STATE["gw"].list()]}


def api_delete(body):
    gw = need_gw()
    try:
        gw.delete(int(body["ext"]), body["proto"])
        return {"logs": [("ok", f"{body['ext']}/{body['proto']} 삭제")]}
    except Exception as e:
        return {"logs": [("bad", f"{body['ext']}/{body['proto']} 삭제 실패: {e}")]}


def api_firewall(body):
    port = get_port(body)
    if os.name != "nt":
        return {"logs": [("bad", "방화벽 자동 설정은 윈도우에서만 돼요.")]}
    import ctypes
    cmds = []
    for proto in protos_of(body.get("proto", "TCP")):
        name = f"Minecraft {proto} {port}"
        cmds.append(f'netsh advfirewall firewall delete rule name="{name}" >nul 2>&1 & '
                    f'netsh advfirewall firewall add rule name="{name}" dir=in action=allow '
                    f'protocol={proto} localport={port}')
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", "/c " + " & ".join(cmds), None, 0)
    if r > 32:
        return {"logs": [("ok", f"방화벽에 {port} 포트 허용 규칙을 추가했습니다.")]}
    return {"logs": [("bad", "방화벽 설정이 취소되었거나 실패했습니다.")]}


def api_test(body):
    port = get_port(body)
    bedrock = body.get("proto") == "UDP"
    logs = []
    if not bedrock:
        if local_server_running(port):
            logs.append(("ok", f"내 PC에서 {port} 포트로 서버가 켜져 있어요."))
        else:
            logs.append(("bad", f"내 PC에서 {port} 포트로 응답하는 서버가 없어요. 서버를 먼저 켜 주세요."))
            return {"logs": logs, "online": False}
    ip = STATE["public_ip"] or STATE["wan"]
    if not ip:
        logs.append(("bad", "공인 IP를 몰라서 외부 테스트를 할 수 없어요."))
        return {"logs": logs, "online": False}
    try:
        r = check_server_external(ip, port, bedrock)
    except Exception as e:
        logs.append(("bad", f"외부 테스트 실패: {e}"))
        return {"logs": logs, "online": False}
    if r.get("online"):
        pl = r.get("players", {})
        logs.append(("ok", f"밖에서 접속 가능해요! 버전 {r.get('version', '?')}, "
                           f"접속자 {pl.get('online', 0)}/{pl.get('max', '?')}"))
        return {"logs": logs, "online": True}
    logs.append(("bad", "밖에서 접속이 안 돼요. 포트 열기 → 방화벽 허용을 했는지, 이중 NAT 경고가 없는지 "
                        "확인해 주세요. (결과는 1분 정도 캐시될 수 있어요)"))
    return {"logs": logs, "online": False}


def api_ping(_):
    return {"ok": True}


ROUTES = {"discover": api_discover, "open": api_open, "close": api_close, "list": api_list,
          "delete": api_delete, "firewall": api_firewall, "test": api_test, "ping": api_ping}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, data, ctype="application/json; charset=utf-8"):
        raw = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.split("?")[0] == "/":
            cfg = load_cfg()
            html = PAGE.replace("__TOKEN__", TOKEN).replace("__CFG__", json.dumps(cfg, ensure_ascii=False))
            self.send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        STATE["last_ping"] = time.time()
        if self.headers.get("X-Token") != TOKEN:  # 다른 웹사이트가 이 프로그램을 조작하지 못하게
            return self.send(403, {"error": "forbidden"})
        name = self.path.strip("/").replace("api/", "", 1)
        fn = ROUTES.get(name)
        if not fn:
            return self.send(404, {"error": "not found"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            with LOCK:
                self.send(200, fn(body))
        except Exception as e:
            self.send(200, {"logs": [("bad", str(e))]})


def watchdog(server):
    # 브라우저 창을 닫으면 1분 뒤 프로그램도 스스로 종료
    while True:
        time.sleep(5)
        if time.time() - STATE["last_ping"] > 60:
            server.shutdown()
            return


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_port}/"
    try:
        print(f"{APP_NAME} 실행 중: {url}\n브라우저 창을 닫으면 1분 뒤 자동으로 종료됩니다.")
    except Exception:
        pass  # 콘솔 없는 exe로 실행할 때
    threading.Thread(target=watchdog, args=(server,), daemon=True).start()
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    server.serve_forever()


PAGE = r"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>마인크래프트 포트 도우미</title>
<style>
:root{--bg:#14161a;--card:#1d2026;--line:#2b2f37;--text:#e8eaed;--sub:#9aa0aa;--green:#5cc95c;--red:#e5534b;--amber:#e3a63a;--accent:#5cc95c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Malgun Gothic","Apple SD Gothic Neo",system-ui,sans-serif}
.wrap{max-width:760px;margin:0 auto;padding:24px 18px 40px}
header{display:flex;align-items:center;gap:12px;margin-bottom:18px}
.logo{width:40px;height:40px;border-radius:8px;background:linear-gradient(#6fbf4a 0 35%,#8b5a2b 35%);box-shadow:inset 0 -4px 0 rgba(0,0,0,.25)}
h1{font-size:20px;margin:0}
header p{margin:0;color:var(--sub);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:14px}
.card h2{font-size:13px;color:var(--sub);font-weight:600;margin:0 0 12px;letter-spacing:.02em}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.stat{background:#171a1f;border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.stat span{display:block;font-size:12px;color:var(--sub)}
.stat b{font-size:15px;font-weight:600;word-break:break-all}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--sub);margin-right:6px;vertical-align:1px}
.dot.ok{background:var(--green);box-shadow:0 0 8px var(--green)}.dot.bad{background:var(--red)}.dot.wait{background:var(--amber);animation:blink 1s infinite}
@keyframes blink{50%{opacity:.3}}
.warn{display:none;margin-top:12px;padding:10px 12px;border-radius:8px;background:rgba(229,83,75,.12);border:1px solid rgba(229,83,75,.4);color:#f3b1ac;font-size:13px}
.seg{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.seg button{flex:1;min-width:150px;background:#171a1f;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:10px;cursor:pointer;font:inherit;text-align:left}
.seg button small{display:block;color:var(--sub);font-size:12px}
.seg button.on{border-color:var(--accent);background:rgba(92,201,92,.1)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
label{color:var(--sub);font-size:13px}
input,select{background:#171a1f;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px 9px;font:inherit}
input{width:100px}
input:disabled,select:disabled{opacity:.6}
.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:14px}
.btn{border:0;border-radius:8px;padding:12px 10px;font:inherit;font-weight:600;cursor:pointer;background:#2a2e36;color:var(--text);transition:.15s}
.btn:hover{filter:brightness(1.15)}.btn:disabled{opacity:.5;cursor:wait}
.btn.primary{background:var(--accent);color:#0d1a0d}
.btn small{display:block;font-weight:400;font-size:11px;opacity:.75}
.sub{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
.sub .btn{padding:8px 12px;font-weight:500;font-size:13px}
.addr{display:none;margin-top:12px;padding:12px;border-radius:8px;background:rgba(92,201,92,.1);border:1px solid rgba(92,201,92,.4)}
.addr b{font-size:18px;font-family:Consolas,monospace}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 6px;border-bottom:1px solid var(--line)}
th{color:var(--sub);font-weight:500}
td .x{background:none;border:1px solid var(--line);color:var(--sub);border-radius:6px;padding:2px 8px;cursor:pointer}
td .x:hover{color:var(--red);border-color:var(--red)}
.empty{color:var(--sub);text-align:center;padding:14px}
#log{max-height:200px;overflow:auto;font-size:13px;font-family:Consolas,"Malgun Gothic",monospace}
#log div{padding:3px 0;border-bottom:1px dashed #262a31}
#log .ok{color:#9fe39f}#log .bad{color:#f3a39d}#log .info{color:var(--sub)}
#log time{color:#666c76;margin-right:8px}
@media(max-width:560px){.grid,.steps{grid-template-columns:1fr}}
</style></head><body><div class="wrap">
<header><div class="logo"></div><div><h1>마인크래프트 포트 도우미</h1><p>버튼 세 번으로 친구들이 내 서버에 들어올 수 있게</p></div></header>

<div class="card"><h2>네트워크 상태</h2>
 <div class="grid">
  <div class="stat"><span>공유기</span><b><i class="dot wait" id="dRouter"></i><span id="router" style="display:inline;color:inherit;font-size:15px">찾는 중...</span></b></div>
  <div class="stat"><span>내 PC IP</span><b id="local">-</b></div>
  <div class="stat"><span>공유기 외부 IP</span><b id="wan">-</b></div>
  <div class="stat"><span>실제 공인 IP</span><b id="pub">-</b></div>
 </div>
 <div class="warn" id="warn"></div>
</div>

<div class="card"><h2>서버 포트</h2>
 <div class="seg" id="seg">
  <button data-p="java">Java 에디션<small>25565 · TCP</small></button>
  <button data-p="bedrock">베드락 에디션<small>19132 · UDP</small></button>
  <button data-p="custom">직접 입력<small>포트·프로토콜 지정</small></button>
 </div>
 <div class="row">
  <label>포트</label><input id="port" type="number" min="1" max="65535">
  <label>프로토콜</label><select id="proto"><option>TCP</option><option>UDP</option><option>TCP+UDP</option></select>
 </div>
 <div class="steps">
  <button class="btn primary" data-act="open">① 포트 열기<small>공유기에 등록</small></button>
  <button class="btn primary" data-act="firewall">② 방화벽 허용<small>관리자 승인 필요</small></button>
  <button class="btn primary" data-act="test">③ 접속 테스트<small>밖에서 들어와 보기</small></button>
 </div>
 <div class="sub">
  <button class="btn" data-act="close">포트 닫기</button>
  <button class="btn" id="copy">친구용 주소 복사</button>
 </div>
 <div class="addr" id="addr">친구에게 이 주소를 알려 주세요: <b id="addrText"></b></div>
</div>

<div class="card"><h2>공유기에 열려 있는 포트</h2>
 <table><thead><tr><th>외부포트</th><th>프로토콜</th><th>내부 IP</th><th>내부포트</th><th>설명</th><th></th></tr></thead>
 <tbody id="list"><tr><td colspan="6" class="empty">-</td></tr></tbody></table>
 <div class="sub"><button class="btn" id="refresh">새로고침</button><button class="btn" id="rediscover">공유기 다시 찾기</button></div>
</div>

<div class="card"><h2>기록</h2><div id="log"></div></div>
</div>
<script>
const TOKEN="__TOKEN__";
const CFG=__CFG__;
const PRESETS={java:[25565,"TCP"],bedrock:[19132,"UDP"],custom:null};
let preset=CFG.preset in PRESETS?CFG.preset:"java", st={};
const $=id=>document.getElementById(id);

async function api(name,body={}){
  const r=await fetch("/api/"+name,{method:"POST",headers:{"Content-Type":"application/json","X-Token":TOKEN},body:JSON.stringify(body)});
  const d=await r.json(); (d.logs||[]).forEach(([k,m])=>log(m,k)); return d;
}
function log(msg,kind="info"){
  const el=document.createElement("div"); el.className=kind;
  el.innerHTML="<time>"+new Date().toTimeString().slice(0,8)+"</time>";
  el.appendChild(document.createTextNode(msg)); $("log").prepend(el);
}
function form(){return {preset,port:+$("port").value,proto:$("proto").value}}
function setPreset(p){
  preset=p;
  document.querySelectorAll("#seg button").forEach(b=>b.classList.toggle("on",b.dataset.p===p));
  const v=PRESETS[p];
  if(v){$("port").value=v[0];$("proto").value=v[1];}
  else if(CFG.preset==="custom"){$("port").value=CFG.port;$("proto").value=CFG.proto;}
  $("port").disabled=$("proto").disabled=!!v;
}
function showStatus(s){
  st=s;
  $("router").textContent=s.found?s.router:"찾지 못함";
  $("dRouter").className="dot "+(s.found?"ok":"bad");
  $("local").textContent=s.local_ip||"-"; $("wan").textContent=s.wan||"-";
  $("pub").textContent=s.public_ip||"확인 실패";
  $("warn").style.display=s.warn?"block":"none"; $("warn").textContent="⚠ "+s.warn;
}
async function discover(){
  $("router").textContent="찾는 중..."; $("dRouter").className="dot wait";
  log("공유기(UPnP)를 찾는 중...");
  const d=await api("discover"); showStatus(d.status); refresh();
}
async function refresh(){
  const d=await api("list"), tb=$("list"); tb.innerHTML="";
  if(!d.items.length){tb.innerHTML='<tr><td colspan="6" class="empty">열려 있는 포트가 없어요</td></tr>';return;}
  d.items.forEach(i=>{
    const tr=document.createElement("tr");
    [i.ext,i.proto,i.client,i.int,i.desc].forEach(v=>{const td=document.createElement("td");td.textContent=v;tr.appendChild(td)});
    const td=document.createElement("td"),b=document.createElement("button");
    b.className="x";b.textContent="삭제";b.onclick=async()=>{await api("delete",{ext:i.ext,proto:i.proto});refresh()};
    td.appendChild(b);tr.appendChild(td);tb.appendChild(tr);
  });
}
function address(){
  const ip=st.public_ip||st.wan, p=+$("port").value;
  return ip?(p===25565?ip:ip+":"+p):"";
}
document.querySelectorAll("#seg button").forEach(b=>b.onclick=()=>setPreset(b.dataset.p));
document.querySelectorAll("[data-act]").forEach(b=>b.onclick=async()=>{
  const act=b.dataset.act; b.disabled=true;
  if(act==="test") log("외부 접속 테스트 중... (최대 15초)");
  try{
    const d=await api(act,form());
    if(act==="open"||act==="close") refresh();
    if(act==="test"&&d.online){$("addrText").textContent=address();$("addr").style.display="block";}
  }finally{b.disabled=false}
});
$("copy").onclick=async()=>{
  const a=address(); if(!a){log("공인 IP를 아직 확인하지 못했어요.","bad");return;}
  try{await navigator.clipboard.writeText(a)}catch(e){}
  $("addrText").textContent=a;$("addr").style.display="block";log("친구 접속 주소 복사: "+a,"ok");
};
$("refresh").onclick=refresh; $("rediscover").onclick=discover;
setInterval(()=>api("ping").catch(()=>{}),15000);
setPreset(preset); discover();
</script></body></html>"""


if __name__ == "__main__":
    main()
