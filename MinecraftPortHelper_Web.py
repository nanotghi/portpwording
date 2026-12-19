# -*- coding: utf-8 -*-
"""
마인크래프트 포트 도우미 (웹 화면 + 단계별 가이드)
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
    update_cfg(preset=body.get("preset"), port=port, proto=body.get("proto"))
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



# ---------------------------------------------------------------- 단계별 가이드용 기능
import glob
import subprocess

NO_WINDOW = 0x08000000 if os.name == "nt" else 0
NEW_CONSOLE = 0x00000010 if os.name == "nt" else 0


def run_hidden(args, timeout=15, encoding=None):
    return subprocess.run(args, capture_output=True, text=True, creationflags=NO_WINDOW,
                          timeout=timeout, encoding=encoding, errors="ignore")


def read_props(path):
    props = {}
    with open(path, encoding="latin-1") as f:
        for line in f:
            s = line.strip()
            if not s or s[0] in "#!" or "=" not in s:
                continue
            k, v = s.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def write_props(path, updates):
    lines = []
    if os.path.exists(path):
        with open(path, encoding="latin-1") as f:
            lines = f.read().splitlines()
    done, out = set(), []
    for line in lines:
        s = line.strip()
        if s and s[0] not in "#!" and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k in updates:
                out.append(f"{k}={updates[k]}")
                done.add(k)
                continue
        out.append(line)
    for k, v in updates.items():
        if k not in done:
            out.append(f"{k}={v}")
    with open(path, "w", encoding="latin-1", newline="\n") as f:
        f.write("\n".join(out) + "\n")


def find_jars(folder):
    jars = [os.path.basename(p) for p in glob.glob(os.path.join(folder, "*.jar"))]
    jars.sort(key=lambda n: (0 if "paper" in n.lower() else 1, n.lower()))
    return jars


def required_java(jar):
    m = re.search(r"(?<!\d)1\.(\d+)(?:\.(\d+))?", jar)
    if not m:
        return 21, "버전을 알 수 없어 21 이상을 권장"
    minor, patch = int(m.group(1)), int(m.group(2) or 0)
    mc = f"1.{minor}" + (f".{patch}" if patch else "")
    if (minor, patch) >= (20, 5):
        return 21, mc
    if minor >= 18:
        return 17, mc
    if minor == 17:
        return 16, mc
    return 8, mc


def java_version():
    try:
        r = run_hidden(["java", "-version"])
    except (OSError, subprocess.SubprocessError):
        return 0, ""
    out = ((r.stderr or "") + (r.stdout or "")).strip()
    m = re.search(r'version "(\d+)(?:\.(\d+))?', out)
    if not m:
        return 0, out.splitlines()[0] if out else ""
    major = int(m.group(1))
    if major == 1 and m.group(2):
        major = int(m.group(2))
    line = next((l for l in out.splitlines() if "version" in l), "")
    return major, line


def update_cfg(**kw):
    cfg = load_cfg()
    cfg.update({k: v for k, v in kw.items() if v is not None})
    save_cfg(cfg)


def api_pick_folder(body):
    if os.name != "nt":
        return {"path": "", "logs": [("bad", "폴더 선택 창은 윈도우에서만 돼요. 경로를 직접 입력해 주세요.")]}
    ps = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
          "Add-Type -AssemblyName System.Windows.Forms;"
          "$f=New-Object System.Windows.Forms.FolderBrowserDialog;"
          "$f.Description=$env:PICK_TITLE;"
          "$o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};"
          "if($f.ShowDialog($o) -eq 'OK'){$f.SelectedPath}")
    try:
        env = dict(os.environ, PICK_TITLE=(body or {}).get("title") or "페이퍼 서버 폴더(paper.jar가 있는 폴더)를 선택하세요")
        r = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", ps], capture_output=True, text=True,
                           creationflags=NO_WINDOW, timeout=600, encoding="utf-8", errors="ignore", env=env)
        return {"path": (r.stdout or "").strip()}
    except Exception as e:
        return {"path": "", "logs": [("bad", f"폴더 선택 창을 열지 못했어요: {e}")]}


def api_check_server(body):
    folder = (body.get("folder") or "").strip().strip('"')
    port = get_port(body)
    checks = []

    def add(ok, label, detail="", fix=None, required=True):
        checks.append({"ok": ok, "label": label, "detail": detail, "fix": fix, "required": required})

    if not folder or not os.path.isdir(folder):
        add(False, "서버 폴더", "폴더를 찾을 수 없어요. paper.jar가 들어 있는 폴더를 선택해 주세요.")
        return {"checks": checks, "ok": False, "jar": ""}
    update_cfg(folder=folder, port=port)

    jars = find_jars(folder)
    jar = jars[0] if jars else ""
    if jar:
        add(True, "서버 파일", jar)
    else:
        add(False, "서버 파일", "폴더에 .jar 파일이 없어요. papermc.io에서 Paper를 받아 이 폴더에 넣어 주세요.",
            fix="download_paper")

    need, mc = required_java(jar) if jar else (21, "")
    have, line = java_version()
    if have == 0:
        add(False, "Java 설치", f"Java를 찾지 못했어요. Java {need} 이상을 설치해 주세요.", fix=f"java:{need}")
    elif have < need:
        add(False, "Java 버전", f"설치된 Java {have} → 이 서버({mc})는 Java {need} 이상이 필요해요.", fix=f"java:{need}")
    else:
        add(True, "Java 버전", f"Java {have} (필요: {need} 이상)")

    eula = os.path.join(folder, "eula.txt")
    eula_ok = False
    if os.path.exists(eula):
        eula_ok = "eula=true" in open(eula, encoding="latin-1").read().replace(" ", "").lower()
    add(eula_ok, "EULA 동의", "eula=true 로 되어 있어요." if eula_ok else
        "마인크래프트 EULA에 동의해야 서버가 켜져요.", fix=None if eula_ok else "eula")

    props_path = os.path.join(folder, "server.properties")
    props = read_props(props_path) if os.path.exists(props_path) else {}
    sp = props.get("server-port", "25565")
    sip = props.get("server-ip", "")
    if sp == str(port):
        add(True, "서버 포트", f"server-port={sp}")
    else:
        add(False, "서버 포트", f"server.properties는 {sp}번, 열려는 포트는 {port}번이에요.", fix="props")
    if sip == "":
        add(True, "server-ip", "비어 있음 (정상)")
    else:
        add(False, "server-ip", f"'{sip}'로 되어 있어요. 비워 두지 않으면 접속이 안 될 수 있어요.", fix="props")
    if props.get("online-mode", "true").lower() == "true":
        add(True, "정품 인증(online-mode)", "켜짐: 친구도 정품 계정으로 접속해야 해요.", required=False)
    else:
        add(None, "정품 인증(online-mode)", "꺼짐: 비정품 접속이 가능하지만 보안에 취약해요.", required=False)

    ok = all(c["ok"] for c in checks if c["required"])
    return {"checks": checks, "ok": ok, "jar": jar}


def api_fix_server(body):
    folder = (body.get("folder") or "").strip().strip('"')
    port = get_port(body)
    what = body.get("what")
    if not os.path.isdir(folder):
        raise ValueError("서버 폴더를 찾을 수 없어요.")
    if what == "eula":
        if not body.get("agree"):
            raise ValueError("EULA에 동의해야 설정할 수 있어요.")
        with open(os.path.join(folder, "eula.txt"), "w", encoding="utf-8") as f:
            f.write("# https://aka.ms/MinecraftEULA\neula=true\n")
        return {"logs": [("ok", "eula.txt를 eula=true로 설정했어요.")]}
    if what == "props":
        write_props(os.path.join(folder, "server.properties"), {"server-port": port, "server-ip": ""})
        return {"logs": [("ok", f"server.properties: server-port={port}, server-ip=(비움)으로 고쳤어요.")]}
    raise ValueError("알 수 없는 수정 항목")


def api_check_portmap(body):
    gw, port = need_gw(), get_port(body)
    for it in gw.list():
        if (it.get("NewExternalPort") == str(port) and it.get("NewProtocol", "").upper() == "TCP"):
            client = it.get("NewInternalClient", "")
            if client == STATE["local_ip"]:
                return {"ok": True, "logs": [("ok", f"공유기에 {port}/TCP → {client} 등록 확인")]}
            return {"ok": False, "logs": [("bad", f"{port}/TCP가 다른 PC({client})로 열려 있어요. "
                                                  "'직접 관리' 탭에서 지운 뒤 다시 열어 주세요.")]}
    return {"ok": False, "logs": [("bad", f"공유기 목록에 {port}/TCP가 없어요.")]}


def api_check_firewall(body):
    port = get_port(body)
    if os.name != "nt":
        return {"ok": True}
    try:
        r = run_hidden(["netsh", "advfirewall", "firewall", "show", "rule", f"name=Minecraft TCP {port}"])
        ok = r.returncode == 0
    except Exception:
        ok = False
    return {"ok": ok, "logs": [("ok", "방화벽 허용 규칙 확인") if ok else
                               ("bad", "방화벽 허용 규칙이 아직 없어요.")]}


def api_start_server(body):
    folder = (body.get("folder") or "").strip().strip('"')
    jar = body.get("jar") or ""
    mem = max(1, min(32, int(body.get("mem") or 4)))
    if not jar or not os.path.exists(os.path.join(folder, jar)):
        raise ValueError("서버 파일(.jar)을 찾을 수 없어요. 1단계를 먼저 확인해 주세요.")
    update_cfg(mem=mem)
    rcon_ensure(folder)  # 프로그램에서 화이트리스트/OP를 바로 관리할 수 있게
    subprocess.Popen(["java", f"-Xms{mem}G", f"-Xmx{mem}G", "-jar", jar, "nogui"],
                     cwd=folder, creationflags=NEW_CONSOLE)
    return {"logs": [("ok", f"서버를 새 창에서 켰어요 (메모리 {mem}GB). 처음 켤 때는 1~2분 걸릴 수 있어요.")]}


def api_set_option(body):
    update_cfg(auto_start=bool(body.get("auto_start")))
    return {"ok": True}


def api_check_listen(body):
    port = get_port(body)
    return {"ok": local_server_running(port)}


# ---------------------------------------------------------------- 플레이어 관리 (화이트리스트 / OP)
import hashlib
import struct
import uuid as uuidlib

NAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
COLOR_RE = re.compile(r"§.")


class Rcon:
    """마인크래프트 RCON (서버에 명령어를 보내는 기능)"""

    def __init__(self, port, password):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=4)
        self.rid = 0
        if self._send(3, password) == -1:
            self.sock.close()
            raise PermissionError("RCON 비밀번호가 맞지 않아요.")

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("RCON 연결이 끊겼어요.")
            buf += chunk
        return buf

    def _send(self, ptype, body):
        self.rid += 1
        data = struct.pack("<ii", self.rid, ptype) + body.encode("utf-8") + b"\x00\x00"
        self.sock.sendall(struct.pack("<i", len(data)) + data)
        length = struct.unpack("<i", self._recv_exact(4))[0]
        pkt = self._recv_exact(length)
        rid = struct.unpack("<i", pkt[:4])[0]
        self.last = pkt[8:-2].decode("utf-8", errors="replace")
        return rid

    def cmd(self, command):
        self._send(2, command)
        return COLOR_RE.sub("", self.last).strip()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def server_folder(body):
    folder = (body.get("folder") or "").strip().strip('"')
    if not folder or not os.path.isdir(folder):
        raise ValueError("서버 폴더가 지정되지 않았어요. 단계별 가이드 1단계에서 폴더를 먼저 지정해 주세요.")
    return folder


def rcon_ensure(folder):
    """server.properties에 RCON을 켜 둔다. (다음 서버 시작부터 적용)"""
    path = os.path.join(folder, "server.properties")
    props = read_props(path) if os.path.exists(path) else {}
    updates = {}
    if props.get("enable-rcon", "false").lower() != "true":
        updates["enable-rcon"] = "true"
    if not props.get("rcon.password"):
        updates["rcon.password"] = secrets.token_urlsafe(18)
    if not props.get("rcon.port"):
        updates["rcon.port"] = "25575"
    if props.get("broadcast-rcon-to-ops", "true").lower() != "false":
        updates["broadcast-rcon-to-ops"] = "false"
    if updates:
        write_props(path, updates)
    return bool(updates)


def rcon_open(folder):
    path = os.path.join(folder, "server.properties")
    if not os.path.exists(path):
        return None
    p = read_props(path)
    if p.get("enable-rcon", "false").lower() != "true" or not p.get("rcon.password"):
        return None
    try:
        return Rcon(int(p.get("rcon.port", "25575") or 25575), p["rcon.password"])
    except Exception:
        return None


def read_json_list(folder, name):
    try:
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def write_json_list(folder, name, data):
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def lookup_player(folder, name):
    """닉네임 → (정확한 닉네임, UUID). 정품 서버는 모장 서버에서 조회."""
    props = read_props(os.path.join(folder, "server.properties")) if os.path.exists(
        os.path.join(folder, "server.properties")) else {}
    if props.get("online-mode", "true").lower() == "true":
        req = urllib.request.Request(f"https://api.mojang.com/users/profiles/minecraft/{name}",
                                     headers={"User-Agent": "MCPortHelper"})
        try:
            raw = urllib.request.urlopen(req, timeout=8).read()
        except urllib.error.HTTPError as e:
            if e.code in (204, 404):
                raise ValueError(f"'{name}' 정품 계정을 찾을 수 없어요. 닉네임을 확인해 주세요.")
            raise
        except (urllib.error.URLError, OSError):
            raise ValueError("모장 서버에 연결하지 못해 닉네임을 확인할 수 없어요. 인터넷 연결을 확인해 주세요.")
        if not raw:
            raise ValueError(f"'{name}' 정품 계정을 찾을 수 없어요. 닉네임을 확인해 주세요.")
        d = json.loads(raw)
        return d["name"], str(uuidlib.UUID(d["id"]))
    h = bytearray(hashlib.md5(("OfflinePlayer:" + name).encode("utf-8")).digest())
    h[6] = (h[6] & 0x0F) | 0x30
    h[8] = (h[8] & 0x3F) | 0x80
    return name, str(uuidlib.UUID(bytes=bytes(h)))


def players_snapshot(folder, rc):
    props = read_props(os.path.join(folder, "server.properties")) if os.path.exists(
        os.path.join(folder, "server.properties")) else {}
    online = []
    if rc:
        try:
            out = rc.cmd("list")
            if ":" in out:
                online = [n.strip() for n in out.split(":", 1)[1].split(",") if n.strip()]
        except Exception:
            pass
    return {
        "whitelist_on": props.get("white-list", "false").lower() == "true",
        "whitelist": sorted((e.get("name", "") for e in read_json_list(folder, "whitelist.json")), key=str.lower),
        "ops": sorted(({"name": e.get("name", ""), "level": e.get("level", 4)}
                       for e in read_json_list(folder, "ops.json")), key=lambda x: x["name"].lower()),
        "online": online,
        "online_mode": props.get("online-mode", "true").lower() == "true",
    }


def api_players(body):
    folder = server_folder(body)
    port = get_port(body)
    running = local_server_running(port)
    rc = rcon_open(folder) if running else None
    try:
        if running and rc:
            mode, msg = "rcon", "서버가 켜져 있어요. 바꾸는 즉시 적용돼요."
        elif running:
            mode = "restart"
            msg = ("서버가 켜져 있지만 원격 관리(RCON)가 꺼져 있어서 프로그램에서 바꿀 수 없어요. "
                   "'원격 관리 켜기'를 누른 뒤 서버를 한 번 재시작해 주세요.")
        else:
            mode, msg = "file", "서버가 꺼져 있어요. 설정 파일을 직접 고치고, 다음에 서버를 켤 때 적용돼요."
        return {"mode": mode, "msg": msg, **players_snapshot(folder, rc)}
    finally:
        if rc:
            rc.close()


def api_player_action(body):
    folder = server_folder(body)
    port = get_port(body)
    action = body.get("action")
    name = (body.get("name") or "").strip()
    if action in ("wl_add", "wl_remove", "op", "deop", "kick") and not NAME_RE.match(name):
        raise ValueError("닉네임은 영어·숫자·밑줄(_) 3~16자로 입력해 주세요.")

    running = local_server_running(port)
    rc = rcon_open(folder) if running else None
    try:
        if rc:
            command = {"wl_add": f"whitelist add {name}", "wl_remove": f"whitelist remove {name}",
                       "wl_on": "whitelist on", "wl_off": "whitelist off",
                       "op": f"op {name}", "deop": f"deop {name}", "kick": f"kick {name}",
                       "stop": "stop"}.get(action)
            if not command:
                raise ValueError("알 수 없는 동작")
            out = rc.cmd(command)
            if action == "wl_on":
                rc.cmd("whitelist reload")
            return {"logs": [("ok", f"/{command} → {out or '완료'}")]}
        if running:
            raise ValueError("서버가 켜져 있는 동안에는 원격 관리(RCON)가 켜져 있어야 바꿀 수 있어요. "
                             "'원격 관리 켜기'를 누른 뒤 서버를 재시작해 주세요.")

        # 서버가 꺼져 있을 때: 파일 직접 수정
        props_path = os.path.join(folder, "server.properties")
        if action in ("wl_on", "wl_off"):
            on = "true" if action == "wl_on" else "false"
            write_props(props_path, {"white-list": on, "enforce-whitelist": on})
            return {"logs": [("ok", f"화이트리스트를 {'켰어요' if on == 'true' else '껐어요'}. (서버를 켜면 적용)")]}
        if action == "stop":
            raise ValueError("서버가 이미 꺼져 있어요.")
        if action == "kick":
            raise ValueError("서버가 꺼져 있어서 내보낼 수 없어요.")

        if action in ("wl_add", "op"):
            real, uid = lookup_player(folder, name)
            if action == "wl_add":
                wl = [e for e in read_json_list(folder, "whitelist.json") if e.get("uuid") != uid]
                wl.append({"uuid": uid, "name": real})
                write_json_list(folder, "whitelist.json", wl)
                return {"logs": [("ok", f"{real} 님을 화이트리스트에 추가했어요.")]}
            props = read_props(props_path) if os.path.exists(props_path) else {}
            level = int(props.get("op-permission-level", "4") or 4)
            ops = [e for e in read_json_list(folder, "ops.json") if e.get("uuid") != uid]
            ops.append({"uuid": uid, "name": real, "level": level, "bypassesPlayerLimit": False})
            write_json_list(folder, "ops.json", ops)
            return {"logs": [("ok", f"{real} 님에게 OP를 줬어요.")]}

        fname = "whitelist.json" if action == "wl_remove" else "ops.json"
        items = read_json_list(folder, fname)
        left = [e for e in items if e.get("name", "").lower() != name.lower()]
        write_json_list(folder, fname, left)
        what = "화이트리스트에서 뺐어요" if action == "wl_remove" else "OP를 해제했어요"
        return {"logs": [("ok", f"{name} 님을 {what}." if len(left) < len(items) else f"{name} 님은 목록에 없어요.")]}
    finally:
        if rc:
            rc.close()


def api_enable_rcon(body):
    folder = server_folder(body)
    changed = rcon_ensure(folder)
    if not changed:
        return {"logs": [("ok", "원격 관리(RCON)는 이미 켜져 있어요. 서버가 켜져 있다면 재시작하면 적용돼요.")]}
    return {"logs": [("ok", "원격 관리(RCON)를 켰어요. 서버를 재시작하면 프로그램에서 바로 관리할 수 있어요. "
                            "(비밀번호는 자동으로 정했고, RCON 포트는 공유기에서 열지 않아요)")]}



# ---------------------------------------------------------------- 치지직 연동 관리 (JumpMapDonation 플러그인)
CHZZK_NAME_RE = re.compile(r"^[^\s/\\:*?\"<>|]{1,20}$")


def jmd_plugin_dir(folder):
    d = os.path.join(folder, "plugins", "JumpMapDonation")
    jar = glob.glob(os.path.join(folder, "plugins", "JumpMapDonation*.jar"))
    return d if (os.path.isdir(d) or jar) else None


def chzzk_offline_accounts(folder):
    d = jmd_plugin_dir(folder)
    if not d:
        return []
    names = []
    for p in glob.glob(os.path.join(d, "chzzk", "*.json")):
        names.append(urllib.parse.unquote(os.path.splitext(os.path.basename(p))[0]))
    return sorted(names)


def chzzk_config_state(folder):
    """config.yml 의 chzzk 설정이 채워졌는지만 확인 (값은 읽어서 보여주지 않음)"""
    d = jmd_plugin_dir(folder)
    path = os.path.join(d, "config.yml") if d else ""
    if not path or not os.path.exists(path):
        return {"enabled": False, "has_client": False}
    enabled = has_id = has_secret = False
    in_chzzk = False
    for line in open(path, encoding="utf-8", errors="ignore"):
        if re.match(r"^chzzk:\s*$", line):
            in_chzzk = True
            continue
        if in_chzzk and re.match(r"^\S", line):
            in_chzzk = False
        if not in_chzzk:
            continue
        m = re.match(r"^  (enabled|client-id|client-secret):\s*(.*?)\s*(#.*)?$", line)
        if m:
            v = m.group(2).strip().strip('"\'')
            if m.group(1) == "enabled":
                enabled = v.lower() == "true"
            elif m.group(1) == "client-id":
                has_id = bool(v)
            else:
                has_secret = bool(v)
    return {"enabled": enabled, "has_client": has_id and has_secret}


def parse_chzzk_status(text):
    accounts, notes = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("==="):
            continue
        if line.startswith("효과 대상:") or " : " not in line:
            notes.append(line)
            continue
        name, rest = line.split(" : ", 1)
        state = re.split(r" \(| - ", rest, 1)[0]
        last = re.search(r"\(마지막 후원 ([^)]*)\)", rest)
        prob = rest.split(" - 문제: ", 1)[1] if " - 문제: " in rest else ""
        kind = ("ok" if "수신 중" in state else "bad" if "로그인 필요" in state
                else "run" if ("연결" in state or "시도" in state) else "idle")
        accounts.append({"name": name, "state": state, "kind": kind,
                         "last": last.group(1) if last else "", "problem": prob})
    return accounts, notes


def api_chzzk(body):
    folder = server_folder(body)
    port = get_port(body)
    action = body.get("action", "status")
    if not jmd_plugin_dir(folder):
        return {"mode": "noplugin", "msg": "이 서버 폴더의 plugins 폴더에 JumpMapDonation 플러그인이 없어요."}
    cfg = chzzk_config_state(folder)
    running = local_server_running(port)
    rc = rcon_open(folder) if running else None
    if not rc:
        if running:
            msg = ("서버가 켜져 있지만 원격 관리(RCON)가 꺼져 있어요. '플레이어 관리' 탭에서 "
                   "'원격 관리 켜기'를 누른 뒤 서버를 재시작해 주세요.")
            mode = "restart"
        else:
            msg = "서버가 꺼져 있어요. 서버를 켜면 연결 상태를 보고 로그인·시작·테스트를 할 수 있어요."
            mode = "off"
        return {"mode": mode, "msg": msg, "config": cfg,
                "accounts": [{"name": n, "state": "서버 꺼짐", "kind": "idle", "last": "", "problem": ""}
                             for n in chzzk_offline_accounts(folder)], "notes": []}
    try:
        name = (body.get("name") or "").strip()
        logs, extra = [], {}
        if action in ("login", "logincode", "logout") or (action in ("start", "stop") and name):
            if not CHZZK_NAME_RE.match(name):
                raise ValueError("이름은 띄어쓰기 없이 20자 이내로 입력해 주세요. (예: 철수)")
        if action == "login":
            out = rc.cmd(f"jmchzzk login {name}")
            m = re.search(r"https?://\S+", out)
            if not m:
                raise ValueError(out or "로그인 주소를 받지 못했어요.")
            extra = {"url": m.group(0),
                     "local_ok": "자동으로 완료" in out,
                     "detail": [l for l in out.splitlines() if l.startswith("- ") and "다른 PC" not in l]}
            logs.append(("ok", f"[{name}] 로그인 주소를 만들었어요. (15분 안에 로그인해 주세요)"))
        elif action == "logincode":
            url = (body.get("url") or "").strip()
            if not url.startswith("http") or " " in url:
                raise ValueError("로그인 후 주소창에 있던 주소 전체(http로 시작)를 붙여 넣어 주세요.")
            out = rc.cmd(f"jmchzzk logincode {name} {url}")
            logs.append(("ok" if "처리 중" in out else "bad", f"[{name}] {out}"))
        elif action in ("start", "stop", "logout"):
            out = rc.cmd(f"jmchzzk {action} {name}".strip())
            logs.append(("ok", out))
        elif action == "test":
            amount = int(body.get("amount") or 0)
            if amount <= 0:
                raise ValueError("금액을 숫자로 입력해 주세요.")
            nick = re.sub(r"\s+", "", body.get("nick") or "") or "테스트"
            out = rc.cmd(f"jmchzzk test {amount} {nick[:20]}")
            logs.append(("ok", f"후원 테스트 {amount:,}원 → {out}"))
        elif action == "reload":
            out = rc.cmd("jmchzzk reload")
            logs.append(("ok", out))
        accounts, notes = parse_chzzk_status(rc.cmd("jmchzzk status"))
        prices = []
        try:
            for m in re.finditer(r"-\s*(.+?)\s*\[key: ([^\]]+)\]\s*:\s*(\d+)원", rc.cmd("jmprice list")):
                prices.append({"name": m.group(1), "key": m.group(2), "amount": int(m.group(3))})
        except Exception:
            pass
        if accounts == [] and notes and ("준비되지" in notes[0] or "client-id" in notes[0]):
            mode, msg = "notready", notes[0]
            notes = []
        else:
            mode, msg = "rcon", "서버에 연결됐어요. 바꾸는 즉시 적용돼요."
        return {"mode": mode, "msg": msg, "config": cfg, "accounts": accounts, "notes": notes,
                "prices": prices, "logs": logs, **extra}
    finally:
        rc.close()



# ---------------------------------------------------------------- 후원 순위 오버레이 (예전 server.ps1 을 옮긴 것)
import shutil

RANK_PORT = 8791         # 조작 화면 + 내 OBS (이 PC에서만)
RANK_PUBLIC_PORT = 8792  # 읽기 전용 오버레이 (공유 링크가 닿는 유일한 포트)
RANK_RELAY_RE = re.compile(r"^/(auth|open)/v1/[A-Za-z0-9/_\-?=&%.,~]*$")
RANK_STORE_RE = re.compile(r"^/api/store/(state|secret|lease|public)$")
RANK = {"servers": [], "tunnel": None, "downloading": False, "share_error": False, "error": ""}
RANK_LOCK = threading.Lock()


def resource_dir():
    return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def rank_pages_dir():
    return os.path.join(resource_dir(), "donation_rank")


def rank_data_dir():
    d = os.path.join(base_dir(), "donation_rank_data")
    os.makedirs(d, exist_ok=True)
    return d


def rank_running():
    return bool(RANK["servers"])


class RankHandler(BaseHTTPRequestHandler):
    public = False

    def log_message(self, *a):
        pass

    def _send(self, code, data, ctype="application/json; charset=utf-8"):
        STATE["last_ping"] = time.time()  # 조작 화면이나 OBS가 열려 있는 동안 프로그램이 꺼지지 않게
        if isinstance(data, str):
            data = data.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def _page(self, name):
        with open(os.path.join(rank_pages_dir(), name), "rb") as f:
            self._send(200, f.read(), "text/html; charset=utf-8")

    def _public_json(self):
        path = os.path.join(rank_data_dir(), "public.json")
        if os.path.exists(path):
            with open(path, "rb") as f:
                self._send(200, f.read())
        else:
            self._send(200, "null")

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        path = urllib.parse.urlsplit(self.path).path
        if self.public:  # 공유 링크용: 오버레이 보기만 가능
            if method != "GET":
                return self._send(405, "{}")
            if path == "/overlay":
                return self._page("overlay.html")
            if path == "/api/public":
                return self._public_json()
            return self._send(404, "{}")

        pages = {"/": "control.html", "/overlay": "overlay.html", "/callback": "callback.html"}
        if method == "GET" and path in pages:
            return self._page(pages[path])
        # 다른 웹사이트가 이 프로그램을 건드리지 못하게 하는 표시
        if path.startswith("/api/") and self.headers.get("X-Local") != "1":
            return self._send(403, "{}")
        if path == "/api/public":
            return self._public_json()
        if path == "/api/share":
            if method == "POST":
                body = self._body()
                if self.headers.get("X-Action") == "stop":
                    rank_stop_share()
                else:
                    rank_start_share()
            return self._send(200, json.dumps(rank_share_state()))
        if path == "/api/relay":
            return self._relay(method)
        m = RANK_STORE_RE.match(path)
        if m:
            f = os.path.join(rank_data_dir(), m.group(1) + ".json")
            if method == "POST":
                data = self._body()
                with RANK_LOCK:
                    with open(f + ".tmp", "wb") as out:
                        out.write(data)
                    os.replace(f + ".tmp", f)
                return self._send(200, "{}")
            if os.path.exists(f):
                with open(f, "rb") as fh:
                    return self._send(200, fh.read())
            return self._send(200, "null")
        self._send(404, "{}")

    def _relay(self, method):
        target = self.headers.get("X-Path") or ""
        if not RANK_RELAY_RE.match(target):
            return self._send(400, '{"code":400,"message":"bad path"}')
        headers = {"Content-Type": "application/json", "User-Agent": "Mozilla/5.0 DonationRank"}
        if self.headers.get("X-Token"):
            headers["Authorization"] = "Bearer " + self.headers["X-Token"]
        if self.headers.get("X-Client-Id"):
            headers["Client-Id"] = self.headers["X-Client-Id"]
            headers["Client-Secret"] = self.headers.get("X-Client-Secret", "")
        body = self._body() if method == "POST" else None
        req = urllib.request.Request("https://openapi.chzzk.naver.com" + target, data=body,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return self._send(r.status, r.read())
        except urllib.error.HTTPError as e:
            return self._send(e.code, e.read() or b"{}")
        except Exception:
            return self._send(502, '{"code":502,"message":"CHZZK API unreachable"}')


class RankPublicHandler(RankHandler):
    public = True


class _Srv6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def rank_start():
    if rank_running():
        return {"logs": [("ok", "후원 순위가 이미 켜져 있어요.")]}
    servers = []
    try:
        servers.append(ThreadingHTTPServer(("127.0.0.1", RANK_PORT), RankHandler))
        servers.append(ThreadingHTTPServer(("127.0.0.1", RANK_PUBLIC_PORT), RankPublicHandler))
    except OSError:
        for s in servers:
            s.server_close()
        raise ValueError(f"{RANK_PORT}/{RANK_PUBLIC_PORT}번 포트를 열 수 없어요. 예전 start.bat(검은 창)이나 "
                         "다른 포트 도우미 창에서 후원 순위가 이미 켜져 있을 수 있어요. 그 창을 닫고 다시 시도해 주세요.")
    # 브라우저가 localhost 를 IPv6(::1)로 찾는 경우도 받기 (실패해도 괜찮음)
    for port, h in ((RANK_PORT, RankHandler), (RANK_PUBLIC_PORT, RankPublicHandler)):
        try:
            servers.append(_Srv6(("::1", port), h))
        except OSError:
            pass
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    RANK["servers"] = servers
    return {"logs": [("ok", "후원 순위를 켰어요. 조작 화면: http://localhost:8791/")]}


def rank_stop():
    rank_stop_share()
    for s in RANK["servers"]:
        try:
            s.shutdown()
            s.server_close()
        except Exception:
            pass
    RANK["servers"] = []
    return {"logs": [("ok", "후원 순위를 껐어요.")]}


# ---- 공유 링크: Cloudflare 빠른 터널을 읽기 전용 포트에 연결
def _cloudflared():
    return os.path.join(rank_data_dir(), "cloudflared.exe")


def _tunnel_log():
    return os.path.join(rank_data_dir(), "tunnel.log")


def _start_tunnel():
    try:
        os.remove(_tunnel_log())
    except OSError:
        pass
    err = open(_tunnel_log(), "wb")
    out = open(os.path.join(rank_data_dir(), "tunnel-out.log"), "wb")
    RANK["tunnel"] = subprocess.Popen(
        [_cloudflared(), "tunnel", "--no-autoupdate", "--url", f"http://localhost:{RANK_PUBLIC_PORT}",
         "--http-host-header", f"localhost:{RANK_PUBLIC_PORT}"],
        stdout=out, stderr=err, creationflags=NO_WINDOW)


def _download_then_start():
    part = _cloudflared() + ".part"
    try:
        url = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
        req = urllib.request.Request(url, headers={"User-Agent": "MCPortHelper"})
        with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
            shutil.copyfileobj(r, f)
        os.replace(part, _cloudflared())
        _start_tunnel()
    except Exception:
        RANK["share_error"] = True
    finally:
        RANK["downloading"] = False


def rank_start_share():
    RANK["share_error"] = False
    if RANK["downloading"]:
        return
    t = RANK["tunnel"]
    if t and t.poll() is None:
        return
    try:
        if os.path.exists(_cloudflared()):
            _start_tunnel()
        else:
            RANK["downloading"] = True
            threading.Thread(target=_download_then_start, daemon=True).start()
    except Exception:
        RANK["share_error"] = True


def rank_stop_share():
    t = RANK["tunnel"]
    if t and t.poll() is None:
        try:
            t.kill()
        except Exception:
            pass
    RANK["tunnel"] = None
    RANK["share_error"] = False


def rank_share_state():
    if RANK["downloading"]:
        return {"state": "downloading"}
    if RANK["share_error"]:
        return {"state": "error"}
    t = RANK["tunnel"]
    if not t:
        return {"state": "idle"}
    if t.poll() is not None:
        return {"state": "error"}
    try:
        with open(_tunnel_log(), encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        text = ""
    m = re.search(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", text)
    if m:
        return {"state": "ready", "url": m.group(0) + "/overlay"}
    return {"state": "starting"}


def api_rank(body):
    action = body.get("action", "status")
    logs = []
    if action == "start":
        logs = rank_start()["logs"]
    elif action == "stop":
        logs = rank_stop()["logs"]
    elif action == "auto":
        update_cfg(rank_auto=bool(body.get("value")))
    elif action == "import":
        src = (body.get("folder") or "").strip().strip('"')
        cand = [src, os.path.join(src, "data")]
        found = next((c for c in cand if c and os.path.exists(os.path.join(c, "secret.json"))), None)
        if not found:
            raise ValueError("그 폴더에서 예전 설정(data 폴더의 secret.json)을 찾지 못했어요. "
                             "start.bat이 있던 폴더를 골라 주세요.")
        if rank_running():
            raise ValueError("후원 순위를 먼저 끈 다음 가져와 주세요.")
        n = 0
        for name in ("state.json", "secret.json", "public.json"):
            p = os.path.join(found, name)
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(rank_data_dir(), name))
                n += 1
        logs = [("ok", f"예전 설정 {n}개 파일을 가져왔어요. (치지직 앱 설정, 참가자 연결, 점수)")]
    has_secret = os.path.exists(os.path.join(rank_data_dir(), "secret.json"))
    return {"running": rank_running(), "share": rank_share_state(), "has_setup": has_secret,
            "auto": bool(load_cfg().get("rank_auto")), "logs": logs}



ROUTES = {"discover": api_discover, "open": api_open, "close": api_close, "list": api_list,
          "delete": api_delete, "firewall": api_firewall, "test": api_test, "ping": api_ping,
          "pick_folder": api_pick_folder, "check_server": api_check_server, "fix_server": api_fix_server,
          "check_portmap": api_check_portmap, "check_firewall": api_check_firewall,
          "start_server": api_start_server, "check_listen": api_check_listen,
          "set_option": api_set_option, "players": api_players,
          "player_action": api_player_action, "enable_rcon": api_enable_rcon, "chzzk": api_chzzk, "rank": api_rank}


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
    url = f"http://localhost:{server.server_port}/"
    try:  # 브라우저가 localhost 를 IPv6(::1)로 찾는 경우
        s6 = _Srv6(("::1", server.server_port), Handler)
        threading.Thread(target=s6.serve_forever, daemon=True).start()
    except OSError:
        pass
    try:
        print(f"{APP_NAME} 실행 중: {url}\n브라우저 창을 닫으면 1분 뒤 자동으로 종료됩니다.")
    except Exception:
        pass  # 콘솔 없는 exe로 실행할 때
    threading.Thread(target=watchdog, args=(server,), daemon=True).start()
    if load_cfg().get("rank_auto"):
        try:
            rank_start()
        except Exception:
            pass
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    finally:
        rank_stop()


PAGE = r"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>마인크래프트 포트 도우미</title>
<style>
:root{--bg:#14161a;--card:#1d2026;--line:#2b2f37;--text:#e8eaed;--sub:#9aa0aa;--green:#5cc95c;--red:#e5534b;--amber:#e3a63a;--accent:#5cc95c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 "Malgun Gothic","Apple SD Gothic Neo",system-ui,sans-serif}
a{color:#7fd17f}
.wrap{max-width:780px;margin:0 auto;padding:24px 18px 40px}
header{display:flex;align-items:center;gap:12px;margin-bottom:18px}
.logo{width:40px;height:40px;border-radius:8px;background:linear-gradient(#6fbf4a 0 35%,#8b5a2b 35%);box-shadow:inset 0 -4px 0 rgba(0,0,0,.25)}
h1{font-size:20px;margin:0}
header p{margin:0;color:var(--sub);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:14px}
.card h2{font-size:13px;color:var(--sub);font-weight:600;margin:0 0 12px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.stat{background:#171a1f;border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.stat>span{display:block;font-size:12px;color:var(--sub)}
.stat b{font-size:14px;font-weight:600;word-break:break-all}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--sub);margin-right:6px;vertical-align:1px}
.dot.ok{background:var(--green);box-shadow:0 0 8px var(--green)}.dot.bad{background:var(--red)}.dot.wait{background:var(--amber);animation:blink 1s infinite}
@keyframes blink{50%{opacity:.3}}
.warn{display:none;margin-top:12px;padding:10px 12px;border-radius:8px;background:rgba(229,83,75,.12);border:1px solid rgba(229,83,75,.4);color:#f3b1ac;font-size:13px}
.tabs{display:flex;gap:6px;margin-bottom:14px}
.tabs{flex-wrap:wrap}.tabs button{flex:1;min-width:120px;background:var(--card);border:1px solid var(--line);color:var(--sub);border-radius:10px;padding:10px;font:inherit;font-weight:600;cursor:pointer}
.tabs button.on{color:var(--text);border-color:var(--accent);background:rgba(92,201,92,.08)}
.view{display:none}.view.on{display:block}
/* 단계 */
.progress{height:6px;background:#262a31;border-radius:3px;overflow:hidden;margin:2px 0 14px}
.progress i{display:block;height:100%;width:0;background:var(--accent);transition:.4s}
.step{background:var(--card);border:1px solid var(--line);border-radius:12px;margin-bottom:10px;overflow:hidden}
.step.cur{border-color:rgba(92,201,92,.6)}
.head{display:flex;align-items:center;gap:12px;padding:13px 16px;cursor:pointer}
.num{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;font-weight:700;background:#2a2e36;color:var(--sub);flex:none}
.step.ok .num{background:var(--green);color:#0d1a0d}.step.bad .num{background:var(--red);color:#fff}.step.run .num{background:var(--amber);color:#1a1205}
.head h3{margin:0;font-size:15px;flex:1}
.head h3 small{display:block;font-weight:400;color:var(--sub);font-size:12px}
.badge{font-size:12px;padding:2px 9px;border-radius:20px;background:#2a2e36;color:var(--sub);white-space:nowrap}
.step.ok .badge{background:rgba(92,201,92,.15);color:#9fe39f}.step.bad .badge{background:rgba(229,83,75,.15);color:#f3a39d}.step.run .badge{background:rgba(227,166,58,.15);color:#f0c674}
.body{display:none;padding:0 16px 16px 56px}
.step.open .body{display:block}
.body p{margin:0 0 10px;color:#c9cdd3}
.msg{margin-top:10px;padding:9px 12px;border-radius:8px;font-size:13px;display:none}
.msg.ok{display:block;background:rgba(92,201,92,.1);border:1px solid rgba(92,201,92,.35);color:#b7ebb7}
.msg.bad{display:block;background:rgba(229,83,75,.1);border:1px solid rgba(229,83,75,.35);color:#f3b1ac}
.msg.run{display:block;background:rgba(227,166,58,.1);border:1px solid rgba(227,166,58,.35);color:#f0d08f}
.checks{list-style:none;margin:10px 0 0;padding:0}
.checks li{display:flex;gap:10px;align-items:flex-start;padding:8px 0;border-bottom:1px dashed #2a2e36}
.checks .ic{width:20px;flex:none;text-align:center;font-weight:700}
.checks .ic.y{color:var(--green)}.checks .ic.n{color:var(--red)}.checks .ic.q{color:var(--amber)}
.checks .t{flex:1}.checks .t b{display:block;font-size:13px}.checks .t span{color:var(--sub);font-size:12.5px}
.fixbox{margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.tip{font-size:12.5px;color:var(--sub);margin-top:10px;padding-left:10px;border-left:2px solid var(--line)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
label{color:var(--sub);font-size:13px}
input,select{background:#171a1f;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px 9px;font:inherit}
input.path{flex:1;min-width:220px}
input.pnum{width:90px}
input:disabled,select:disabled{opacity:.6}
.btn{border:0;border-radius:8px;padding:9px 14px;font:inherit;font-weight:600;cursor:pointer;background:#2a2e36;color:var(--text);transition:.15s}
.btn:hover{filter:brightness(1.15)}.btn:disabled{opacity:.5;cursor:default}
.btn.primary{background:var(--accent);color:#0d1a0d}
.btn.sm{padding:5px 10px;font-size:12.5px;font-weight:500}
.addr{margin:6px 0 10px;padding:14px;border-radius:10px;background:rgba(92,201,92,.1);border:1px solid rgba(92,201,92,.4);text-align:center}
.addr b{display:block;font-size:22px;font-family:Consolas,monospace;margin:4px 0}
/* 직접 관리 */
.seg{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.seg button{flex:1;min-width:150px;background:#171a1f;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:10px;cursor:pointer;font:inherit;text-align:left}
.seg button small{display:block;color:var(--sub);font-size:12px}
.seg button.on{border-color:var(--accent);background:rgba(92,201,92,.1)}
.three{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:12px}
.three .btn{padding:12px 10px}
.sub{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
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
.auto{border-color:rgba(92,201,92,.45);background:linear-gradient(180deg,rgba(92,201,92,.07),var(--card))}
.autorow{display:flex;gap:14px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.hint{color:var(--sub);font-size:13px}
.btn.big{padding:13px 26px;font-size:16px}
.chk{display:inline-flex;gap:6px;align-items:center;margin-top:10px;cursor:pointer}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.chip{display:inline-flex;align-items:center;gap:4px;background:#171a1f;border:1px solid var(--line);border-radius:20px;padding:4px 6px 4px 12px;font-size:13px}
.chip button{background:none;border:0;color:var(--sub);cursor:pointer;font-size:15px;line-height:1;padding:0 4px}
.chip button:hover{color:var(--red)}
td .x{margin-left:4px}
.toggle{display:inline-flex;align-items:center;gap:8px;background:none;border:0;color:var(--sub);font:inherit;font-weight:600;cursor:pointer}
.toggle i{width:42px;height:24px;border-radius:12px;background:#3a3f48;position:relative;transition:.2s}
.toggle i::after{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;transition:.2s}
.toggle.on{color:#9fe39f}.toggle.on i{background:var(--green)}.toggle.on i::after{left:21px}
.wrap{transition:max-width .2s}body.wide .wrap{max-width:1200px}
.rkframe{padding:0;overflow:hidden}
#rkFrame{width:100%;height:max(720px,calc(100vh - 140px));border:0;display:block;background:#16151a}
@media(max-width:620px){.grid{grid-template-columns:repeat(2,1fr)}.three{grid-template-columns:1fr}.body{padding-left:16px}}
</style></head><body><div class="wrap">
<header><div class="logo"></div><div><h1>마인크래프트 포트 도우미</h1><p>페이퍼 서버를 친구들에게 여는 과정을 하나씩 같이 해요</p></div></header>

<div class="card"><h2>네트워크 상태</h2>
 <div class="grid">
  <div class="stat"><span>공유기</span><b><i class="dot wait" id="dRouter"></i><span id="router">찾는 중...</span></b></div>
  <div class="stat"><span>내 PC IP</span><b id="local">-</b></div>
  <div class="stat"><span>공유기 외부 IP</span><b id="wan">-</b></div>
  <div class="stat"><span>실제 공인 IP</span><b id="pub">-</b></div>
 </div>
 <div class="warn" id="warn"></div>
</div>

<div class="tabs"><button class="on" data-tab="guide">단계별 가이드</button><button data-tab="players">플레이어 관리</button><button data-tab="chzzk">치지직 연동</button><button data-tab="rank">후원 순위</button><button data-tab="manual">직접 관리</button></div>

<!-- ================= 단계별 가이드 ================= -->
<div class="view on" id="v-guide">
 <div class="card auto">
  <div class="autorow"><div><h2 style="margin:0 0 2px">한 번에 서버 열기</h2><span class="hint">서버 폴더만 지정해 두면 점검 → 포트 열기 → 방화벽 → 서버 실행 → 외부 테스트까지 자동으로 진행해요.</span></div>
  <button class="btn primary big" id="autoGo">▶ 서버 열기</button></div>
  <label class="chk"><input type="checkbox" id="autoStart"> 이 프로그램을 켜면 바로 자동으로 서버 열기</label>
  <div class="msg" id="autoMsg"></div>
 </div>
 <div class="progress"><i id="bar"></i></div>

 <div class="step" data-s="1"><div class="head"><div class="num">1</div><h3>서버 폴더 준비<small>Paper 파일 · Java · EULA · server.properties</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <p>페이퍼 서버 파일(paper-xxx.jar)이 들어 있는 폴더를 고르면, 서버가 켜질 준비가 됐는지 하나씩 점검해요.</p>
   <div class="row"><input class="path" id="folder" placeholder="예: C:\MinecraftServer"><button class="btn" id="pick">찾아보기</button></div>
   <div class="row"><label>서버 포트</label><input class="pnum" id="gport" type="number" min="1" max="65535" value="25565"><button class="btn primary" id="check1">점검하기</button></div>
   <ul class="checks" id="checks"></ul>
   <div class="msg" id="m1"></div>
  </div></div>

 <div class="step" data-s="2"><div class="head"><div class="num">2</div><h3>공유기 확인<small>UPnP 지원 · 이중 NAT 여부</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <p>공유기를 찾아서, 이 프로그램으로 포트를 열 수 있는 환경인지 확인해요.</p>
   <button class="btn primary" id="go2">공유기 확인</button>
   <div class="msg" id="m2"></div>
   <div class="tip" id="tip2" style="display:none"></div>
  </div></div>

 <div class="step" data-s="3"><div class="head"><div class="num">3</div><h3>포트 열기<small>공유기에 포트포워딩 등록</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <p>공유기에 "<b id="p3">25565</b>번 포트로 들어오는 접속은 내 PC로 보내 줘"라고 등록해요.</p>
   <button class="btn primary" id="go3">포트 열기</button>
   <div class="msg" id="m3"></div>
  </div></div>

 <div class="step" data-s="4"><div class="head"><div class="num">4</div><h3>방화벽 허용<small>윈도우 방화벽에 예외 추가</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <p>윈도우 방화벽이 친구들의 접속을 막지 않도록 허용 규칙을 추가해요. 누르면 <b>관리자 승인 창</b>이 뜨는데 "예"를 눌러 주세요.</p>
   <div class="row"><button class="btn primary" id="go4">방화벽 허용</button><button class="btn" id="re4">다시 확인</button></div>
   <div class="msg" id="m4"></div>
  </div></div>

 <div class="step" data-s="5"><div class="head"><div class="num">5</div><h3>서버 켜기<small>페이퍼 서버 실행 · 포트 응답 확인</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <p>서버를 새 창에서 켜고, 켜질 때까지 기다렸다가 확인해요. 이미 직접 켰다면 "켜져 있는지 확인"을 누르세요.</p>
   <div class="row"><label>메모리</label><select id="mem"><option>2</option><option>3</option><option selected>4</option><option>6</option><option>8</option></select><label>GB</label>
    <button class="btn primary" id="go5">서버 시작</button><button class="btn" id="re5">켜져 있는지 확인</button></div>
   <div class="msg" id="m5"></div>
   <div class="tip">메모리는 PC 전체 메모리의 절반 이하로 정해 주세요. (16GB PC라면 4~6GB)</div>
  </div></div>

 <div class="step" data-s="6"><div class="head"><div class="num">6</div><h3>외부 접속 테스트<small>인터넷 밖에서 실제로 들어와 보기</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <p>외부 서비스(mcsrvstat.us)가 내 공인 IP로 서버에 접속해 봐요. 친구가 접속하는 것과 같은 방식이에요.</p>
   <button class="btn primary" id="go6">접속 테스트</button>
   <div class="msg" id="m6"></div>
   <div class="tip" id="tip6" style="display:none"></div>
  </div></div>

 <div class="step" data-s="7"><div class="head"><div class="num">7</div><h3>친구 초대<small>접속 주소 공유</small></h3><span class="badge">대기</span></div>
  <div class="body">
   <div class="addr">친구에게 이 주소를 알려 주세요<b id="addr7">-</b><button class="btn primary sm" id="copy7">주소 복사</button></div>
   <div class="tip">• 마인크래프트 → 멀티플레이 → 서버 추가 → 위 주소 입력<br>
   • 나는 같은 집 안이라 <b>localhost</b>로 접속하세요. (공인 IP로는 안 들어가질 수 있어요)<br>
   • 공인 IP는 공유기를 재부팅하면 바뀔 수 있어요. 안 되면 이 화면에서 주소를 다시 확인하세요.<br>
   • 다음에 서버를 열 때는 이 프로그램을 켜고 "▶ 서버 열기"만 누르면 돼요. (PC IP가 바뀌어도 다시 맞춰 줘요)</div>
  </div></div>

 <div class="row" style="margin-top:6px"><button class="btn" id="restart">처음부터 점검</button></div>
</div>

<!-- ================= 플레이어 관리 ================= -->
<div class="view" id="v-players">
 <div class="card">
  <div class="autorow"><h2 style="margin:0">서버 상태</h2>
   <div class="row" style="margin:0"><button class="btn sm" id="pRefresh">새로고침</button><button class="btn sm" id="pRcon" style="display:none">원격 관리 켜기</button><button class="btn sm" id="pStop" style="display:none">서버 끄기</button></div></div>
  <div class="msg" id="pMode"></div>
 </div>

 <div class="card">
  <div class="autorow"><div><h2 style="margin:0 0 2px">화이트리스트</h2><span class="hint">켜 두면 목록에 있는 사람만 들어올 수 있어요.</span></div>
   <button class="toggle" id="wlToggle"><i></i><span>꺼짐</span></button></div>
  <div class="row" style="margin-top:12px"><input id="wlName" placeholder="마인크래프트 닉네임" maxlength="16"><button class="btn primary" id="wlAdd">추가</button></div>
  <div class="chips" id="wlList"></div>
 </div>

 <div class="card">
  <h2 style="margin:0 0 2px">OP (관리자)</h2><span class="hint">OP는 명령어(게임모드 변경, 텔레포트 등)를 쓸 수 있어요. 믿을 수 있는 사람에게만 주세요.</span>
  <div class="row" style="margin-top:12px"><input id="opName" placeholder="마인크래프트 닉네임" maxlength="16"><button class="btn primary" id="opAdd">OP 주기</button></div>
  <table><thead><tr><th>닉네임</th><th>권한 레벨</th><th></th></tr></thead><tbody id="opList"></tbody></table>
 </div>

 <div class="card" id="onlineCard" style="display:none">
  <h2>지금 접속 중인 플레이어</h2>
  <table><tbody id="onList"></tbody></table>
 </div>
</div>

<!-- ================= 치지직 연동 ================= -->
<div class="view" id="v-chzzk">
 <div class="card">
  <div class="autorow"><div><h2 style="margin:0 0 2px">치지직 연동 (JumpMapDonation)</h2><span class="hint">스트리머 계정을 연결해 두면 후원이 오는 즉시 점프맵에 효과가 걸려요.</span></div>
   <div class="row" style="margin:0"><button class="btn sm" id="czRefresh">새로고침</button><button class="btn sm" id="czReload">설정 다시 불러오기</button></div></div>
  <div class="msg" id="czMode"></div>
  <div class="tip" id="czCfg" style="display:none"></div>
 </div>

 <div class="card">
  <div class="autorow"><h2 style="margin:0">연결된 스트리머</h2>
   <div class="row" style="margin:0"><button class="btn sm" id="czStartAll">전체 시작</button><button class="btn sm" id="czStopAll">전체 멈춤</button></div></div>
  <table style="margin-top:8px"><thead><tr><th>이름</th><th>상태</th><th>마지막 후원</th><th></th></tr></thead><tbody id="czList"></tbody></table>
  <div class="tip" id="czNotes" style="display:none"></div>
 </div>

 <div class="card">
  <h2 style="margin:0 0 2px">스트리머 추가 (로그인)</h2><span class="hint">이름은 구분용이에요. 스트리머마다 한 번만 로그인하면 돼요. (토큰은 30일 동안 유지)</span>
  <div class="row" style="margin-top:12px"><input id="czName" placeholder="이름 (예: 철수)" maxlength="20"><button class="btn primary" id="czLogin">로그인 주소 만들기</button></div>
  <div id="czLoginBox" style="display:none">
   <div class="addr" style="text-align:left">
    <div style="font-size:13px;color:var(--sub);margin-bottom:6px"><span id="czLoginName" style="font-weight:700;color:var(--text)"></span> 님의 치지직 로그인 주소 (15분 안에 사용)</div>
    <input id="czUrl" readonly style="width:100%;font-family:Consolas,monospace;font-size:12px">
    <div class="row" style="margin:8px 0 0"><button class="btn primary sm" id="czOpen">이 PC에서 열기</button><button class="btn sm" id="czCopyUrl">주소 복사 (다른 사람에게 보내기)</button></div>
   </div>
   <div class="tip"><b>서버 PC의 스트리머</b>: "이 PC에서 열기" → 작은 로그인 창에서 치지직 로그인 → 권한 허용. 연결되면 그 작은 창은 닫아도 돼요.<br>
   <b>다른 PC의 스트리머</b>: 주소를 복사해서 보내 주세요. 그 사람이 로그인하고 권한을 허용하면 "연결할 수 없음" 페이지가 떠도 괜찮아요.
   그 페이지의 <b>주소창 주소 전체</b>를 받아서 아래에 붙여 넣으세요.</div>
   <div class="row" style="margin-top:10px"><input id="czCode" class="path" placeholder="http://localhost:8080/callback?code=... 주소 전체 붙여넣기"><button class="btn primary" id="czCodeGo">로그인 마무리</button></div>
   <div class="msg" id="czWait"></div>
  </div>
 </div>

 <div class="card">
  <h2 style="margin:0 0 2px">후원 테스트</h2><span class="hint">실제 후원 없이, 후원이 온 것처럼 효과를 걸어 봐요. (서버에 접속한 사람 모두에게 적용돼요)</span>
  <div class="row" style="margin-top:12px"><input id="czAmount" class="pnum" type="number" min="1" placeholder="금액" style="width:120px"><label>원</label>
   <input id="czNick" placeholder="후원자 닉네임 (선택)" maxlength="20"><button class="btn primary" id="czTest">테스트</button></div>
  <div class="row" id="czPresets"></div>
 </div>
</div>

<!-- ================= 후원 순위 ================= -->
<div class="view" id="v-rank">
 <div class="card">
  <div class="autorow"><div><h2 style="margin:0 0 2px">합방 후원 순위 오버레이</h2><span class="hint">참가자들이 각자 채널에서 받은 치지직 후원을 합산해 순위를 보여 줘요. (후원 1등이 벌칙)</span></div>
   <div class="row" style="margin:0"><button class="btn primary" id="rkStart">켜기</button><button class="btn" id="rkStop">끄기</button></div></div>
  <div class="msg" id="rkState"></div>
  <label class="chk"><input type="checkbox" id="rkAuto"> 이 프로그램을 켜면 후원 순위도 자동으로 켜기</label>
 </div>

 <div class="card rkframe">
  <div id="rkOff" class="empty" style="padding:40px 10px">후원 순위가 꺼져 있어요. 위의 <b>켜기</b>를 누르면 조작 화면이 여기에 나와요.</div>
  <iframe id="rkFrame" title="후원 순위 조작 화면" allow="clipboard-write; clipboard-read" style="display:none"></iframe>
 </div>

 <div class="card">
  <h2>OBS 주소</h2>
  <div class="row"><label style="min-width:118px">내 OBS 브라우저 소스</label><input id="rkObs" readonly value="http://localhost:8791/overlay" style="flex:1;font-family:Consolas,monospace"><button class="btn sm" data-copy="rkObs">복사</button></div>
  <div class="tip">너비 460, 높이 600으로 넣어 주세요. 다른 참가자용 링크는 위 조작 화면의 <b>"공유 링크 만들기"</b>로 만들어요. (켤 때마다 바뀌어요)</div>
  <div class="row" id="rkShareRow" style="margin-top:6px;display:none"><label style="min-width:118px">공유 링크</label><input id="rkShare" readonly style="flex:1;font-family:Consolas,monospace"><button class="btn sm" data-copy="rkShare">복사</button></div>
 </div>

 <div class="card">
  <h2>처음 한 번만</h2>
  <div class="tip" style="margin-top:0">1. 치지직 Developers에서 앱을 만들고 <b>로그인 리디렉션 URL</b>을 <code>http://localhost:8791/callback</code> 으로, 권한은 <b>유저 정보 조회 · 후원 조회</b>로 해 주세요.<br>
  2. 위 조작 화면의 "치지직 앱 설정"에 Client ID / Secret을 넣고, 참가자마다 "승인 링크 복사"로 승인을 받아요.<br>
  3. 참가자에게는 아래 안내문을 같이 보내 주세요.</div>
  <div class="row" style="margin-top:10px"><button class="btn sm" id="rkGuide">참가자 안내문 복사</button>
   <button class="btn sm" id="rkImport">예전 start.bat 폴더에서 설정 가져오기</button></div>
 </div>

 <div class="card">
  <h2>알아둘 점</h2>
  <div class="tip" style="margin-top:0">• 이 프로그램이 켜져 있는 동안의 후원만 집계돼요. 빠진 금액은 조작 화면의 "금액 보정"으로 더해 주세요.<br>
  • 투네이션 같은 외부 후원, 치지직 미션 후원은 자동으로 안 잡힐 수 있어요.<br>
  • 조작 화면에는 실제 금액이 보여요. 방송 화면에 잡히지 않게 해 주세요.<br>
  • 치지직 앱 비밀키와 참가자 연결 정보는 이 프로그램 옆 <code>donation_rank_data</code> 폴더에 저장돼요. 다른 사람에게 보내지 마세요.<br>
  • 조작 화면은 이 탭 안에서 돌아가요. 다른 탭을 보고 있어도 집계는 계속되지만, <b>이 프로그램 창(브라우저 탭)을 닫으면 집계가 멈춰요.</b></div>
 </div>
</div>

<!-- ================= 직접 관리 ================= -->
<div class="view" id="v-manual">
<div class="card"><h2>서버 포트</h2>
 <div class="seg" id="seg">
  <button data-p="java">Java 에디션<small>25565 · TCP</small></button>
  <button data-p="bedrock">베드락 에디션<small>19132 · UDP</small></button>
  <button data-p="custom">직접 입력<small>포트·프로토콜 지정</small></button>
 </div>
 <div class="row">
  <label>포트</label><input class="pnum" id="port" type="number" min="1" max="65535">
  <label>프로토콜</label><select id="proto"><option>TCP</option><option>UDP</option><option>TCP+UDP</option></select>
 </div>
 <div class="three">
  <button class="btn primary" data-act="open">① 포트 열기</button>
  <button class="btn primary" data-act="firewall">② 방화벽 허용</button>
  <button class="btn primary" data-act="test">③ 접속 테스트</button>
 </div>
 <div class="sub"><button class="btn" data-act="close">포트 닫기</button><button class="btn" id="copy">친구용 주소 복사</button></div>
</div>
<div class="card"><h2>공유기에 열려 있는 포트</h2>
 <table><thead><tr><th>외부포트</th><th>프로토콜</th><th>내부 IP</th><th>내부포트</th><th>설명</th><th></th></tr></thead>
 <tbody id="list"><tr><td colspan="6" class="empty">-</td></tr></tbody></table>
 <div class="sub"><button class="btn" id="refresh">새로고침</button><button class="btn" id="rediscover">공유기 다시 찾기</button></div>
</div>
</div>

<div class="card"><h2>기록</h2><div id="log"></div></div>
</div>
<script>
const TOKEN="__TOKEN__";
const CFG=__CFG__;
const PRESETS={java:[25565,"TCP"],bedrock:[19132,"UDP"],custom:null};
let preset=CFG.preset in PRESETS?CFG.preset:"java", st={}, jar="";
const $=id=>document.getElementById(id);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

async function api(name,body={},quiet=false){
  const r=await fetch("/api/"+name,{method:"POST",headers:{"Content-Type":"application/json","X-Token":TOKEN},body:JSON.stringify(body)});
  const d=await r.json(); if(!quiet)(d.logs||[]).forEach(([k,m])=>log(m,k)); return d;
}
function log(msg,kind="info"){
  const el=document.createElement("div"); el.className=kind;
  el.innerHTML="<time>"+new Date().toTimeString().slice(0,8)+"</time>";
  el.appendChild(document.createTextNode(msg)); $("log").prepend(el);
}
function esc(s){const d=document.createElement("div");d.textContent=s;return d.innerHTML}

/* ---------- 탭 ---------- */
document.querySelectorAll(".tabs button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll(".tabs button").forEach(x=>x.classList.toggle("on",x===b));
  document.querySelectorAll(".view").forEach(v=>v.classList.toggle("on",v.id==="v-"+b.dataset.tab));
  if(b.dataset.tab==="manual") refresh();
  if(b.dataset.tab==="players") loadPlayers();
  if(b.dataset.tab==="chzzk") cz("status",{},true);
  rkWatch(b.dataset.tab==="rank"); document.body.classList.toggle("wide",b.dataset.tab==="rank"); if(b.dataset.tab==="rank") rk("status",{},true);
});

/* ---------- 상태 ---------- */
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
  const d=await api("discover"); showStatus(d.status); return d.status;
}
function address(port){
  const ip=st.public_ip||st.wan; port=+port;
  return ip?(port===25565?ip:ip+":"+port):"";
}

/* ---------- 단계별 가이드 ---------- */
const STEP=n=>document.querySelector('.step[data-s="'+n+'"]');
const gport=()=>+$("gport").value||25565;
const done=new Set();
function setStep(n,state,text,msg){
  const s=STEP(n); s.classList.remove("ok","bad","run"); if(state) s.classList.add(state);
  s.querySelector(".badge").textContent=text||{ok:"완료",bad:"확인 필요",run:"진행 중"}[state]||"대기";
  const m=$("m"+n); if(m&&msg!==undefined){m.className="msg "+(state||"");m.innerHTML=msg;}
  if(state==="ok") done.add(n); else done.delete(n);
  $("bar").style.width=(done.size/7*100)+"%";
}
function openStep(n){
  document.querySelectorAll(".step").forEach(s=>{const on=+s.dataset.s===n;s.classList.toggle("open",on);s.classList.toggle("cur",on);});
  STEP(n).scrollIntoView({behavior:"smooth",block:"nearest"});
}
document.querySelectorAll(".step .head").forEach(h=>h.onclick=()=>{
  const s=h.parentElement; const open=!s.classList.contains("open");
  document.querySelectorAll(".step").forEach(x=>{x.classList.remove("open","cur")});
  if(open){s.classList.add("open","cur")}
});
function next(n){ if(n<7){openStep(n+1)} if(n+1===7) showInvite(); }
function withBtn(id,fn){const b=$(id);b.onclick=async()=>{b.disabled=true;try{await fn()}catch(e){log(String(e),"bad")}finally{b.disabled=false}}}

// 1단계
$("folder").value=CFG.folder||""; $("gport").value=CFG.port&&preset!=="bedrock"?CFG.port:25565;
$("gport").oninput=()=>{$("p3").textContent=gport()};
withBtn("pick",async()=>{const d=await api("pick_folder");if(d.path){$("folder").value=d.path;$("check1").click()}});
const FIXES={
  props:()=>'<button class="btn sm primary" data-fix="props">자동으로 고치기</button>',
  eula:()=>'<label><input type="checkbox" id="agree"> <a href="https://aka.ms/MinecraftEULA" target="_blank">마인크래프트 EULA</a>를 읽었고 동의합니다</label> <button class="btn sm primary" data-fix="eula">동의하고 설정</button>',
  download_paper:()=>'<a class="btn sm" href="https://papermc.io/downloads/paper" target="_blank">Paper 다운로드 페이지 열기</a> <span style="color:var(--sub);font-size:12px">받은 jar를 폴더에 넣고 다시 점검</span>',
  java:v=>'<a class="btn sm" href="https://adoptium.net/temurin/releases/?version='+v+'&os=windows" target="_blank">Java '+v+' 다운로드</a> <span style="color:var(--sub);font-size:12px">.msi로 설치 후 이 프로그램을 다시 켜고 점검</span>',
};
async function check1(auto){
  setStep(1,"run","점검 중",'<span>점검하는 중...</span>');
  const d=await api("check_server",{folder:$("folder").value,port:gport()},true);
  (d.logs||[]).forEach(([k,m])=>log(m,k));
  if(!d.checks){setStep(1,"bad",null,"점검하지 못했어요.");return false}
  jar=d.jar||""; $("p3").textContent=gport();
  $("checks").innerHTML=d.checks.map(c=>{
    const ic=c.ok===true?'<span class="ic y">✓</span>':c.ok===false?'<span class="ic n">✗</span>':'<span class="ic q">!</span>';
    let fix="";
    if(c.ok===false&&c.fix){const [k,v]=c.fix.split(":");fix='<div class="fixbox">'+FIXES[k](v)+'</div>'}
    return '<li>'+ic+'<div class="t"><b>'+esc(c.label)+'</b><span>'+esc(c.detail)+'</span>'+fix+'</div></li>';
  }).join("");
  $("checks").querySelectorAll("[data-fix]").forEach(b=>b.onclick=async()=>{
    const what=b.dataset.fix, agree=what==="eula"?($("agree")||{}).checked:false;
    if(what==="eula"&&!agree){log("EULA 동의 체크박스를 먼저 체크해 주세요.","bad");return}
    await api("fix_server",{folder:$("folder").value,port:gport(),what,agree}); check1();
  });
  if(d.ok){setStep(1,"ok",null,"서버 폴더 준비 완료! 다음 단계로 넘어갈게요.");if(!auto){next(1);setTimeout(()=>$("go2").click(),400)}return true}
  const bad=d.checks.filter(c=>c.required&&c.ok===false);
  if(auto===true&&bad.length&&bad.every(c=>c.fix==="props")){
    log("server.properties를 자동으로 고칩니다.","info");
    await api("fix_server",{folder:$("folder").value,port:gport(),what:"props"});
    return check1("fixed");
  }
  setStep(1,"bad",null,"✗ 표시된 항목을 해결한 뒤 다시 점검해 주세요. 버튼으로 바로 고칠 수 있는 항목도 있어요.");return false;
}
withBtn("check1",check1);

// 2단계
async function step2(auto){
  setStep(2,"run",null,"공유기를 찾는 중... (몇 초 걸려요)"); $("tip2").style.display="none";
  const s=await discover();
  if(!s.found){
    setStep(2,"bad",null,"UPnP 공유기를 찾지 못했어요.");
    $("tip2").innerHTML="<b>이렇게 해 보세요</b><br>1. 브라우저 주소창에 공유기 주소(보통 <b>192.168.0.1</b> 또는 <b>192.168.1.1</b>)를 입력해 관리 페이지에 들어가요.<br>2. ipTIME: 고급 설정 → 특수기능 → <b>UPnP 설정</b> → 실행 / 다른 공유기: 'UPnP' 메뉴를 켜요.<br>3. 저장 후 이 단계의 버튼을 다시 눌러 주세요.";
    $("tip2").style.display="block"; return false;
  }
  if(s.warn){
    if(auto){setStep(2,"ok","주의하며 진행","공유기는 찾았지만 문제가 있을 수 있어요: "+esc(s.warn));return true}
    setStep(2,"bad","주의 필요","공유기는 찾았지만 문제가 있을 수 있어요: "+esc(s.warn)+'<div class="fixbox"><button class="btn sm" id="force2">그래도 계속하기</button></div>');
    $("force2").onclick=()=>{setStep(2,"ok","주의하며 진행");next(2)}; return false;
  }
  setStep(2,"ok",null,"공유기 <b>"+esc(s.router)+"</b> 확인! 포트를 열 수 있는 환경이에요."); return true;
}
withBtn("go2",async()=>{ if(await step2(false)) next(2); });

// 3단계
async function step3(){
  if(!st.found){setStep(3,"bad",null,"2단계에서 공유기를 먼저 찾아 주세요.");return false}
  setStep(3,"run",null,"포트 확인 중...");
  let c=await api("check_portmap",{port:gport()},true);
  if(!c.ok){
    setStep(3,"run",null,"포트를 여는 중...");
    await api("open",{preset:"java",port:gport(),proto:"TCP"});
    c=await api("check_portmap",{port:gport()});
  }
  if(c.ok){setStep(3,"ok",null,gport()+"번 포트가 내 PC("+esc(st.local_ip)+")로 열려 있어요.");return true}
  setStep(3,"bad",null,esc((c.logs&&c.logs[0]||["",""])[1])+" 아래 기록을 확인해 주세요.");return false;
}
withBtn("go3",async()=>{ if(await step3()) next(3); });

// 4단계
async function check4(){
  const c=await api("check_firewall",{port:gport()},true);
  if(c.ok){setStep(4,"ok",null,"방화벽 허용 규칙이 있어요.");return true}
  setStep(4,"bad",null,"아직 허용 규칙이 없어요. 관리자 승인 창에서 '예'를 눌렀는지 확인하고 다시 시도해 주세요.");return false;
}
async function step4(){
  if(await check4()) return true;            // 이미 있으면 관리자 창 없이 통과
  setStep(4,"run",null,"관리자 승인 창이 뜨면 '예'를 눌러 주세요...");
  await api("firewall",{port:gport(),proto:"TCP"});
  for(let i=0;i<20;i++){await sleep(1500); const c=await api("check_firewall",{port:gport()},true); if(c.ok) break;}
  return check4();
}
withBtn("go4",async()=>{ if(await step4()) next(4); });
withBtn("re4",async()=>{ if(await check4()) next(4); });

// 5단계
$("mem").value=String(CFG.mem||4);
async function check5(){
  const c=await api("check_listen",{port:gport()},true);
  if(c.ok){setStep(5,"ok",null,"서버가 "+gport()+"번 포트로 켜져 있어요!");return true}
  return false;
}
async function step5(){
  if(await check5()) return true;            // 이미 켜져 있으면 그대로 사용
  await api("start_server",{folder:$("folder").value,jar,mem:+$("mem").value});
  for(let t=0;t<180;t+=3){
    setStep(5,"run",null,"서버가 켜지길 기다리는 중... ("+t+"초) 새로 뜬 검은 창에 'Done'이 나오면 다 켜진 거예요.");
    await sleep(3000); if(await check5()) return true;
  }
  setStep(5,"bad",null,"3분이 지나도 서버가 응답하지 않아요. 서버 창에 빨간 오류가 있는지 확인해 주세요. (Java 버전, EULA, 포트 중복 등)");
  return false;
}
withBtn("go5",async()=>{ if(await step5()) next(5); });
withBtn("re5",async()=>{ if(await check5()) next(5); else setStep(5,"bad",null,gport()+"번 포트로 응답하는 서버가 없어요. '서버 시작'을 누르거나 직접 켜 주세요."); });

// 6단계
async function step6(retries){
  $("tip6").style.display="none";
  for(let i=0;i<=retries;i++){
    if(i>0){ for(let t=20;t>0;t--){setStep(6,"run",null,"방금 연 포트가 반영되길 기다렸다가 다시 테스트해요... ("+t+"초)");await sleep(1000)} }
    setStep(6,"run",null,"밖에서 접속해 보는 중... (최대 15초)");
    const d=await api("test",{port:gport(),proto:"TCP"});
    if(d.online){setStep(6,"ok",null,"🎉 밖에서 접속이 돼요! 친구들이 들어올 수 있어요.");return true}
  }
  setStep(6,"bad",null,"밖에서 접속이 안 돼요.");
  const hints=[];
  if(!done.has(5)) hints.push("5단계: 서버가 켜져 있지 않아요.");
  if(!done.has(3)) hints.push("3단계: 포트가 열려 있지 않아요.");
  if(!done.has(4)) hints.push("4단계: 방화벽 허용이 안 됐어요.");
  if(st.warn) hints.push("이중 NAT 상태라 윗단 공유기(통신사 모뎀 등)도 설정해야 해요.");
  hints.push("방금 바꾼 설정은 1분 정도 지나야 반영될 수 있어요. 잠시 후 다시 테스트해 보세요.");
  hints.push("그래도 안 되면 통신사가 포트를 막았을 수 있어요. 이 경우 playit.gg 같은 터널링 서비스를 써야 해요.");
  $("tip6").innerHTML="<b>확인해 볼 것</b><br>• "+hints.map(esc).join("<br>• "); $("tip6").style.display="block";
  return false;
}
withBtn("go6",async()=>{ if(await step6(0)) next(6); });

// 7단계
function showInvite(){$("addr7").textContent=address(gport())||"공인 IP 확인 실패"; if(st.public_ip||st.wan) setStep(7,"ok","준비 완료");}
withBtn("copy7",async()=>{const a=address(gport());if(!a)return;try{await navigator.clipboard.writeText(a)}catch(e){}log("친구 접속 주소 복사: "+a,"ok")});

/* ---------- 원클릭 자동 실행 ---------- */
let autoRunning=false;
function autoMsg(html,kind){const m=$("autoMsg");m.className="msg "+kind;m.innerHTML=html}
async function autoRun(){
  if(autoRunning) return;
  if(!$("folder").value){autoMsg("먼저 서버 폴더를 지정해 주세요. (1단계의 '찾아보기')","bad");openStep(1);return}
  autoRunning=true; $("autoGo").disabled=true;
  for(let n=1;n<=7;n++) setStep(n,null,"대기","");
  document.querySelectorAll(".step .msg").forEach(m=>m.className="msg");
  log("▶ 자동으로 서버 열기 시작","ok");
  const steps=[
    [1,"서버 폴더 점검", ()=>check1(true)],
    [2,"공유기 확인",    ()=>step2(true)],
    [3,"포트 열기",      step3],
    [4,"방화벽 허용",    step4],
    [5,"서버 켜기",      step5],
    [6,"외부 접속 테스트",()=>step6(1)],
  ];
  try{
    for(const [n,name,fn] of steps){
      openStep(n); autoMsg("<b>"+n+"/6 "+name+"</b> 진행 중...","run");
      if(!await fn()){
        autoMsg("<b>"+n+"단계("+name+")</b>에서 멈췄어요. 펼쳐진 단계의 안내대로 해결한 뒤 다시 눌러 주세요."
                +(n===6?" (서버는 켜져 있어요)":""),"bad");
        log("자동 실행이 "+n+"단계에서 멈췄습니다.","bad");
        return;
      }
    }
    openStep(7); showInvite();
    autoMsg("🎉 서버가 열렸어요! 친구에게 <b>"+esc(address(gport()))+"</b> 를 알려 주세요.","ok");
    log("자동 실행 완료","ok");
  }finally{autoRunning=false; $("autoGo").disabled=false}
}
$("autoGo").onclick=autoRun;
$("autoStart").checked=!!CFG.auto_start;
$("autoStart").onchange=()=>api("set_option",{auto_start:$("autoStart").checked},true);

// 처음부터 점검 (단계별로 직접)
async function runAll(){
  for(let n=1;n<=7;n++) setStep(n,null,"대기","");
  document.querySelectorAll(".step .msg").forEach(m=>m.className="msg");
  openStep(1);
  if($("folder").value) await check1();
}
withBtn("restart",runAll);

/* ---------- 플레이어 관리 ---------- */
let pst={};
function pbody(extra){return Object.assign({folder:$("folder").value,port:gport()},extra||{})}
function mkBtn(text,cls,fn){const b=document.createElement("button");b.className=cls;b.textContent=text;b.onclick=fn;return b}
async function loadPlayers(){
  if(!$("folder").value){$("pMode").className="msg bad";$("pMode").textContent="서버 폴더가 지정되지 않았어요. 단계별 가이드 1단계에서 폴더를 먼저 지정해 주세요.";return}
  const d=await api("players",pbody(),true);
  if(!d.mode){(d.logs||[]).forEach(([k,m])=>log(m,k));return}
  pst=d;
  $("pMode").className="msg "+(d.mode==="rcon"?"ok":d.mode==="restart"?"bad":"run");
  $("pMode").textContent=(d.mode==="rcon"?"🟢 ":d.mode==="restart"?"🔴 ":"⚪ ")+d.msg+(d.online_mode?"":" (비정품 서버 모드)");
  $("pRcon").style.display=d.mode==="rcon"?"none":"";
  $("pStop").style.display=d.mode==="rcon"?"":"none";
  const t=$("wlToggle"); t.classList.toggle("on",d.whitelist_on); t.querySelector("span").textContent=d.whitelist_on?"켜짐":"꺼짐";
  const wl=$("wlList"); wl.innerHTML="";
  if(!d.whitelist.length) wl.innerHTML='<span class="hint">아직 아무도 없어요</span>';
  d.whitelist.forEach(n=>{const c=document.createElement("span");c.className="chip";c.textContent=n;
    c.appendChild(mkBtn("×","",()=>act("wl_remove",n)));wl.appendChild(c)});
  const ol=$("opList"); ol.innerHTML="";
  if(!d.ops.length) ol.innerHTML='<tr><td colspan="3" class="empty">OP가 없어요</td></tr>';
  d.ops.forEach(o=>{const tr=document.createElement("tr");
    tr.innerHTML="<td>"+esc(o.name)+"</td><td>"+o.level+"</td>";
    const td=document.createElement("td");td.appendChild(mkBtn("해제","x",()=>act("deop",o.name)));tr.appendChild(td);ol.appendChild(tr)});
  $("onlineCard").style.display=d.mode==="rcon"?"":"none";
  const on=$("onList"); on.innerHTML="";
  if(!d.online.length) on.innerHTML='<tr><td class="empty">접속 중인 사람이 없어요</td></tr>';
  d.online.forEach(n=>{const tr=document.createElement("tr");const a=document.createElement("td");a.textContent=n;tr.appendChild(a);
    const td=document.createElement("td");td.style.textAlign="right";
    if(!d.whitelist.some(x=>x.toLowerCase()===n.toLowerCase())) td.appendChild(mkBtn("+ 화이트리스트","x",()=>act("wl_add",n)));
    if(!d.ops.some(x=>x.name.toLowerCase()===n.toLowerCase())) td.appendChild(mkBtn("+ OP","x",()=>act("op",n)));
    td.appendChild(mkBtn("내보내기","x",()=>act("kick",n)));
    tr.appendChild(td);on.appendChild(tr)});
}
async function act(action,name){
  await api("player_action",pbody({action,name}));
  await sleep(300); loadPlayers();
}
function addFrom(inputId,action){return async()=>{const n=$(inputId).value.trim();if(!n)return;await act(action,n);$(inputId).value=""}}
withBtn("wlAdd",addFrom("wlName","wl_add")); withBtn("opAdd",addFrom("opName","op"));
$("wlName").onkeydown=e=>{if(e.key==="Enter")$("wlAdd").click()}; $("opName").onkeydown=e=>{if(e.key==="Enter")$("opAdd").click()};
withBtn("wlToggle",()=>act(pst.whitelist_on?"wl_off":"wl_on",""));
withBtn("pRefresh",loadPlayers);
withBtn("pRcon",async()=>{await api("enable_rcon",pbody());loadPlayers()});
withBtn("pStop",async()=>{if(!confirm("서버를 끌까요? 접속 중인 사람은 모두 나가게 돼요."))return;await act("stop","");setTimeout(loadPlayers,4000)});

/* ---------- 치지직 연동 ---------- */
let czWaitFor="", czWaitUntil=0, czTimer=null;
function czPresets(prices){
  const box=$("czPresets"); box.innerHTML="";
  (prices||[]).forEach(p=>box.appendChild(mkBtn(p.name+" "+p.amount.toLocaleString()+"원","btn sm",()=>{$("czAmount").value=p.amount})));
}
async function cz(action,extra,quiet){
  if(!$("folder").value){$("czMode").className="msg bad";$("czMode").textContent="서버 폴더가 지정되지 않았어요. 단계별 가이드 1단계에서 폴더를 먼저 지정해 주세요.";return null}
  const d=await api("chzzk",pbody(Object.assign({action},extra||{})),quiet);
  if(!d.mode) return d;
  const icon={rcon:"🟢 ",off:"⚪ ",restart:"🔴 ",notready:"🟡 ",noplugin:"🔴 "}[d.mode]||"";
  $("czMode").className="msg "+({rcon:"ok",off:"run",notready:"run"}[d.mode]||"bad");
  $("czMode").textContent=icon+d.msg;
  const c=d.config||{}, tips=[];
  if(d.mode!=="noplugin"){
    if(!c.has_client) tips.push("config.yml의 chzzk.client-id / client-secret이 비어 있어요. 치지직 개발자 센터에서 앱을 등록하고 값을 넣어 주세요.");
    if(!c.enabled) tips.push("config.yml의 chzzk.enabled가 true가 아니에요. true로 바꾼 뒤 '설정 다시 불러오기'를 눌러 주세요.");
  }
  $("czCfg").innerHTML=tips.map(esc).join("<br>"); $("czCfg").style.display=tips.length?"block":"none";
  const live=d.mode==="rcon";
  ["czLogin","czCodeGo","czTest","czStartAll","czStopAll"].forEach(id=>$(id).disabled=!live);
  $("czReload").disabled=!(live||d.mode==="notready");
  if(d.prices&&d.prices.length) czPresets(d.prices);
  const tb=$("czList"); tb.innerHTML="";
  const accs=d.accounts||[];
  if(!accs.length) tb.innerHTML='<tr><td colspan="4" class="empty">연결된 스트리머가 없어요. 아래에서 추가해 주세요.</td></tr>';
  accs.forEach(a=>{
    const tr=document.createElement("tr");
    const dot={ok:"ok",bad:"bad",run:"wait"}[a.kind]||"";
    tr.innerHTML="<td><b>"+esc(a.name)+"</b></td><td><i class='dot "+dot+"'></i>"+esc(a.state)+(a.problem?"<br><span class='hint'>"+esc(a.problem)+"</span>":"")+"</td><td>"+esc(a.last||"-")+"</td>";
    const td=document.createElement("td"); td.style.textAlign="right"; td.style.whiteSpace="nowrap";
    if(live){
      if(a.kind==="bad") td.appendChild(mkBtn("다시 로그인","x",()=>{$("czName").value=a.name;$("czLogin").click()}));
      else if(a.kind==="idle") td.appendChild(mkBtn("시작","x",()=>cz("start",{name:a.name})));
      else td.appendChild(mkBtn("멈춤","x",()=>cz("stop",{name:a.name})));
      td.appendChild(mkBtn("삭제","x",()=>{if(confirm("'"+a.name+"' 의 로그인 정보를 지울까요? 다시 쓰려면 로그인을 새로 해야 해요."))cz("logout",{name:a.name})}));
    }
    tr.appendChild(td); tb.appendChild(tr);
  });
  const notes=d.notes||[]; $("czNotes").innerHTML=notes.map(esc).join("<br>"); $("czNotes").style.display=notes.length?"block":"none";
  if(czWaitFor){
    const a=accs.find(x=>x.name===czWaitFor);
    if(a&&a.kind!=="bad"){ $("czWait").className="msg ok"; $("czWait").textContent="✅ "+czWaitFor+" 님 연결 완료! ("+a.state+")"; log(czWaitFor+" 치지직 연결 완료","ok"); czStopWait(); }
  }
  return d;
}
function czStopWait(){czWaitFor="";if(czTimer){clearInterval(czTimer);czTimer=null}}
function czStartWait(name){
  czStopWait(); czWaitFor=name; czWaitUntil=Date.now()+15*60*1000;
  $("czWait").className="msg run"; $("czWait").textContent="⏳ "+name+" 님의 로그인을 기다리는 중... (로그인이 끝나면 자동으로 표시돼요)";
  czTimer=setInterval(async()=>{
    if(Date.now()>czWaitUntil){$("czWait").className="msg bad";$("czWait").textContent="15분이 지나 로그인 주소가 만료됐어요. 다시 만들어 주세요.";czStopWait();return}
    await cz("status",{},true);
  },3000);
}
withBtn("czLogin",async()=>{
  const name=$("czName").value.trim(); if(!name){log("이름을 입력해 주세요.","bad");return}
  const d=await cz("login",{name}); if(!d||!d.url) return;
  $("czLoginName").textContent=name; $("czUrl").value=d.url; $("czCode").value="";
  $("czLoginBox").style.display="block"; czStartWait(name);
});
$("czName").onkeydown=e=>{if(e.key==="Enter")$("czLogin").click()};
$("czOpen").onclick=()=>window.open($("czUrl").value,"chzzk-login","width=520,height=760");
$("czCopyUrl").onclick=async()=>{try{await navigator.clipboard.writeText($("czUrl").value);log("로그인 주소를 복사했어요. 그 스트리머에게 보내 주세요.","ok")}catch(e){$("czUrl").select()}};
withBtn("czCodeGo",async()=>{
  const name=$("czLoginName").textContent||$("czName").value.trim(), url=$("czCode").value.trim();
  if(!url){log("주소를 붙여 넣어 주세요.","bad");return}
  await cz("logincode",{name,url}); if(!czWaitFor) czStartWait(name);
});
withBtn("czTest",async()=>{
  const amount=+$("czAmount").value; if(!amount){log("금액을 입력해 주세요.","bad");return}
  await cz("test",{amount,nick:$("czNick").value});
});
withBtn("czRefresh",()=>cz("status",{},true));
withBtn("czReload",()=>cz("reload"));
withBtn("czStartAll",()=>cz("start"));
withBtn("czStopAll",()=>cz("stop"));

/* ---------- 후원 순위 ---------- */
const RANK_GUIDE=`합방 후원 순위 오버레이 안내예요. 설치할 건 없어요!

[미리 한 번]
1. 제가 보낸 승인 링크를 열고, 본인 치지직 계정으로 로그인해서 승인해 주세요.
   (채널 정보와 후원 내역을 조회하는 권한이에요)
2. 승인하면 "사이트에 연결할 수 없음" 화면이 떠요. 정상이에요.
3. 그때 주소창에 있는 주소 전체를 복사해서 저한테만 보내 주세요.
   단체방이나 방송 화면에는 올리지 말아 주세요.

[방송 당일]
1. 제가 오버레이 링크를 보내 드릴게요.
2. OBS에서 소스 추가 > 브라우저를 고르고 링크를 넣어 주세요.
3. 너비 460, 높이 600으로 맞추면 끝이에요.
   링크는 매번 바뀌니까 당일에 받은 걸로 넣어 주세요.`;
let rkTimer=null;
function rkShow(d){
  if(!d||d.running===undefined) return;
  const s=$("rkState");
  if(d.running){s.className="msg ok";s.innerHTML="🟢 켜져 있어요. "+(d.has_setup?"":"<b>처음이면 조작 화면에서 치지직 앱 설정부터 해 주세요.</b>")}
  else{s.className="msg run";s.textContent="⚪ 꺼져 있어요. '켜기'를 누르면 조작 화면과 OBS 오버레이를 쓸 수 있어요."}
  $("rkStart").disabled=d.running; $("rkStop").disabled=!d.running;
  const f=$("rkFrame");
  if(d.running&&!f.dataset.on){f.dataset.on="1";f.src="http://localhost:8791/";f.style.display="block";$("rkOff").style.display="none"}
  if(!d.running&&f.dataset.on){delete f.dataset.on;f.src="about:blank";f.style.display="none";$("rkOff").style.display="block"}
  $("rkAuto").checked=!!d.auto;
  const sh=d.share||{};
  if(sh.state==="ready"){$("rkShare").value=sh.url;$("rkShareRow").style.display="flex"}else $("rkShareRow").style.display="none";
}
async function rk(action,extra,quiet){const d=await api("rank",Object.assign({action},extra||{}),quiet);rkShow(d);return d}
withBtn("rkStart",()=>rk("start"));
withBtn("rkStop",async()=>{if(!confirm("후원 순위를 끌까요? 끄는 동안 들어온 후원은 집계되지 않아요."))return;await rk("stop")});
$("rkAuto").onchange=()=>rk("auto",{value:$("rkAuto").checked},true);
document.querySelectorAll("[data-copy]").forEach(b=>b.onclick=async()=>{const v=$(b.dataset.copy).value;try{await navigator.clipboard.writeText(v);log("복사했어요: "+v,"ok")}catch(e){$(b.dataset.copy).select()}});
$("rkGuide").onclick=async()=>{try{await navigator.clipboard.writeText(RANK_GUIDE);log("참가자 안내문을 복사했어요. 승인 링크와 같이 보내 주세요.","ok")}catch(e){log("복사하지 못했어요.","bad")}};
withBtn("rkImport",async()=>{const p=await api("pick_folder",{title:"예전 후원 순위 오버레이 폴더(start.bat이 있던 폴더)를 선택하세요"},true);if(!p.path)return;await rk("import",{folder:p.path})});
function rkWatch(on){clearInterval(rkTimer);rkTimer=on?setInterval(()=>rk("status",{},true),3000):null}

/* ---------- 직접 관리 ---------- */
function form(){return {preset,port:+$("port").value,proto:$("proto").value}}
function setPreset(p){
  preset=p;
  document.querySelectorAll("#seg button").forEach(b=>b.classList.toggle("on",b.dataset.p===p));
  const v=PRESETS[p];
  if(v){$("port").value=v[0];$("proto").value=v[1];}
  else if(CFG.preset==="custom"){$("port").value=CFG.port;$("proto").value=CFG.proto||"TCP";}
  $("port").disabled=$("proto").disabled=!!v;
}
async function refresh(){
  const d=await api("list",{},true), tb=$("list"); tb.innerHTML="";
  if(!d.items||!d.items.length){tb.innerHTML='<tr><td colspan="6" class="empty">열려 있는 포트가 없어요</td></tr>';return;}
  d.items.forEach(i=>{
    const tr=document.createElement("tr");
    [i.ext,i.proto,i.client,i.int,i.desc].forEach(v=>{const td=document.createElement("td");td.textContent=v;tr.appendChild(td)});
    const td=document.createElement("td"),b=document.createElement("button");
    b.className="x";b.textContent="삭제";b.onclick=async()=>{await api("delete",{ext:i.ext,proto:i.proto});refresh()};
    td.appendChild(b);tr.appendChild(td);tb.appendChild(tr);
  });
}
document.querySelectorAll("#seg button").forEach(b=>b.onclick=()=>setPreset(b.dataset.p));
document.querySelectorAll("[data-act]").forEach(b=>b.onclick=async()=>{
  const act=b.dataset.act; b.disabled=true;
  if(act==="test") log("외부 접속 테스트 중... (최대 15초)");
  try{ await api(act,form()); if(act==="open"||act==="close") refresh(); }finally{b.disabled=false}
});
$("copy").onclick=async()=>{
  const a=address($("port").value); if(!a){log("공인 IP를 아직 확인하지 못했어요.","bad");return;}
  try{await navigator.clipboard.writeText(a)}catch(e){}
  log("친구 접속 주소 복사: "+a,"ok");
};
$("refresh").onclick=refresh; $("rediscover").onclick=async()=>{await discover();refresh()};
setInterval(()=>api("ping",{},true).catch(()=>{}),15000);

/* ---------- 시작 ---------- */
rk("status",{},true);
setPreset(preset); openStep(1);
discover().then(()=>{
  if($("folder").value){ if(CFG.auto_start) autoRun(); else check1(); }
});
</script></body></html>"""


def _show_error(msg):
    # .pyw(검은 창 없음)로 실행하면 오류가 안 보이니 파일과 알림 창으로 알려 준다
    try:
        with open(os.path.join(base_dir(), "오류기록.txt"), "a", encoding="utf-8") as f:
            f.write(time.strftime("[%Y-%m-%d %H:%M:%S]\n") + msg + "\n\n")
    except Exception:
        pass
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, msg[-1500:], APP_NAME + " - 오류", 0x10)
        except Exception:
            pass


if __name__ == "__main__":
    if sys.version_info < (3, 9):
        _show_error(f"파이썬 3.9 이상이 필요해요. 지금 버전: {sys.version.split()[0]}\npython.org에서 최신 파이썬을 설치해 주세요.")
        sys.exit(1)
    try:
        main()
    except Exception:
        import traceback
        _show_error("프로그램을 실행하지 못했어요. 이 내용을 캡처해서 물어봐 주세요.\n\n" + traceback.format_exc())
