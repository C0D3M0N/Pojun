package agent

// js_audit: SPA/webpack 프런트엔드 소스 유출 감사 분야 도구(v0.4.59).
//
// ## 왜 필요한가
//
// 작업 18(Vue 사이트) 실측: worker는 프런트엔드에 대해 api-recon의 JS 리버싱 사전 문맥만 있고, 체계적인
// 의 sourcemap 탐지——`//# sourceMappingURL=x.js.map`가 가리키는 .map이 공개되면 (webpack
// productionSourceMap가 꺼지지 않았고), sourcesContent에는 **전체 원본 소스 코드**가 있습니다(Vue SFC/인터페이스/
// 키/내부망 주소), CWE-540 소스 정보 노출에 해당하므로 L3만으로도 high로 보고; 키가 적중하면 바로 critical.
// 모델이 "떠올려서" curl .map 하는 것에 의존하는 건 불안정합니다—도메인 도구로 만들어 한 번 호출로 전체 링크 결론을 내도록 합니다.
//
// ## 탐지 체인(스크립트 내 구현, stdlib only)
//
// 1. 진입 HTML → <script src> / modulepreload 추출;
// 2. 각 JS: 끝부분의 sourceMappingURL(외부 링크 또는 data:base64 인라인)을 읽음; 안내 없이도 탐지
//    <js>.map 폴백; bundle에서 hash로 명명된 chunk를 추가로 캐냄(상한 내에서 큐에 넣음);
// 3. .map이 JSON이고 sources를 포함 → 디렉터리 복원 후 디스크에 저장(.vue/.env/config 집계), 비밀키와
//    인터페이스/라우트 스캔(AKIA/개인 키/JWT/AK-SK kv/내부망 대역/URL/API path/router path);
// 4. 각 줄에 JSON 이벤트 하나, summary로 마무리 — worker는 평소처럼 record_fact / report_finding 합니다.
//
// ## 설계 원칙(http_probe와 동일)
//
// **스크립트 생성 + 명령 조합만 하고 스스로 요청을 보내지 않음** — 트래픽 녹화, 승인 제어, 감사는 모두 Bash를 통해
// 자동 적용됩니다(http(s)_proxy 환경 변수로 python urllib이 기록 프록시를 사용).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// jsAuditScriptName은 프론트엔드 소스 감사 스크립트가 Agent 작업 디렉터리에 있는 파일 이름입니다.
const jsAuditScriptName = "js_audit.py"

const jsAuditScript = `#!/usr/bin/env python3
"""js_audit: SPA/webpack 프런트엔드 소스코드 유출 감사.

사용법: python3 js_audit.py --out <outdir> [--ua <user-agent>] <url1> [url2 ...]
url은 진입 HTML(<script src> 추출) 또는 .js 파일 본체일 수 있음.
각 줄마다 JSON 이벤트 출력; 마지막 줄 type=summary. 표준 라이브러리만 사용;
http(s)_proxy 환경 변수 자동 적용(트래픽은 기록 프록시 경유); 인증서 검증 비활성화(curl -k와 동일).
"""
import sys, os, json, re, base64, ssl, zlib, urllib.request, urllib.parse

MAX_BYTES = 3_000_000
MAX_MAP_BYTES = 12_000_000
# 대상 측 신원: UA는 플랫폼 http_request / poc_scaffold와 바이트 단위로 일치(Windows x64 Chrome/131
# 전체 문자열), Accept는 http_request와 동일하게 */*; 이전 문자열은 '(KHTML, like Gecko)'가 빠지고 버전이 두 자리만 있어,
# 전 웹에서 유일하며 대상 측에서 요청 간 연관될 수 있는 지문임.
# Accept-Language / Accept-Encoding은 브라우저 일반 헤더로 http_request와 완전히 같은 형태는 아님:
# http_request는 Accept-Language를 보내지 않고, Accept-Encoding은 Go transport가 자동으로 gzip을 보충함.
# 여기서는 하위 리소스 수집 시나리오에 맞춰 zh-CN과 gzip/deflate를 보충하며, 이는 의도적 선택임('같은 플랫폼에서 도구 교체'의
# 구분 가능성을 줄이기 위함이지, http_request 헤더 집합과 바이트 단위로 같게 하려는 것이 아님).
# Accept-Encoding은 scheme과 무관: Chrome은 http/https 모두에서 br/zstd를 선언하지만 stdlib는 디코딩할 수 없으므로,
# gzip/deflate만 선언하고 _decode에서 실제 압축 해제함 — 평문 대상에서도 이 잔여 차이는 존재하며 TLS와 무관함.
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Accept": "*/*",
      "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
      "Accept-Encoding": "gzip, deflate"}

# --ua 덮어쓰기 값: 기본값은 비어 있으며 위 플랫폼 기본 UA를 유지함을 의미.
# User-Agent만 교체하고 Accept/Accept-Language/Accept-Encoding은 원래 값 유지——
# UA 교체 시 나머지 헤더까지 바꾸면 새로운 헤더 집합 불일치를 만들 수 있음.
UA_OVERRIDE = ""

def _headers():
    if not UA_OVERRIDE:
        return UA
    h = dict(UA)
    h["User-Agent"] = UA_OVERRIDE
    return h

_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE
_opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ctx))

def _gunzip_all(raw, cap):
    # gzip 응답은 여러 멤버가 이어붙은 형태일 수 있음: decompressobj는 첫 멤버만 풀고 나머지는 unused_data에 남김.
    # 멤버를 하나씩 모두 소진할 때까지 풀되 출력은 제한(cap+1); 스트림이 정상 종료되지 않은 경우(예: 서버가 flush만 하고 finish하지 않음)
    # 이미 풀린 부분을 반환하며, 단일 decompress 동작과 일치함.
    out, rest = b"", raw
    while True:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out += d.decompress(rest, cap + 1 - len(out))
        except zlib.error:
            if out:
                return out      # 후속 멤버 손상: 이미 풀린 멤버는 유지, 첫 멤버에는 영향 없음
            raise
        if len(out) > cap:
            return out[:cap + 1]
        if not d.eof or not d.unused_data:
            return out
        rest = d.unused_data

def _decode(raw, enc, cap):
    # Content-Encoding에 따라 압축 해제; 해제 후 최대 cap+1 바이트만 취함(제한, 압축 폭탄 방지).
    # gzip/deflate만 선언: 다중 값(예: 'gzip, br'), 알 수 없는 인코딩 또는 데이터 손상은 복원할 수 없으므로,
    # 명시적으로 warn 이벤트를 보낸 뒤 원본 바이트를 반환 — 호출자가 깨진 데이터를 본문으로 조용히 스캔하게 두면 안 됨.
    enc = (enc or "").strip().lower()
    if enc in ("", "identity"):
        return raw
    if enc in ("gzip", "x-gzip"):
        cands = (16 + zlib.MAX_WBITS,)
    elif enc == "deflate":
        # zlib 헤더 스트림과 'raw' deflate 스트림 모두 서버에서 사용되므로 순차적으로 폴백
        cands = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    else:
        cands = ()
    for wb in cands:
        try:
            if wb > zlib.MAX_WBITS:
                out = _gunzip_all(raw, cap)
            else:
                out = zlib.decompressobj(wb).decompress(raw, cap + 1)
        except zlib.error:
            continue
        if len(out) > cap:
            emit({"type": "warn", "where": "decode", "encoding": enc,
                  "note": "압축 해제 후 읽기 상한을 초과하여 %d 바이트로 잘렸으며, 이후 스캔 결과가 불완전할 수 있음" % cap})
        return out
    emit({"type": "warn", "where": "decode", "encoding": enc,
          "note": "응답 본문을 압축 해제할 수 없음(선언되지 않은 인코딩 또는 데이터 손상), 이후 스캔 결과가 무효일 수 있음"})
    return raw

def fetch(url, cap=MAX_BYTES):
    req = urllib.request.Request(url, headers=_headers())
    with _opener.open(req, timeout=15) as r:
        raw = r.read(cap + 1)
        return r.getcode(), _decode(raw, r.headers.get("Content-Encoding"), cap), r.geturl()

def emit(obj):
    print(json.dumps(obj, ensure_ascii=False))
    sys.stdout.flush()

SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
PRELOAD_RE = re.compile(r'<link[^>]+(?:modulepreload|preload)[^>]+href=["\']([^"\']+\.js[^"\']*)["\']', re.I)
SMU_RE = re.compile(r'[#@]\s*sourceMappingURL=([^\s\'"]+)')
URL_RE = re.compile(r'https?://[^\s"\'<>()\\{}\[\]]{4,120}')
API_RE = re.compile(r'["\'](/(?:api|v[0-9]|rest|gateway|service|prod-api|dev-api)[A-Za-z0-9_\-/.]{2,80})["\']')
ROUTER_RE = re.compile(r'path:\s*["\'](/[^"\']{1,60})["\']')
CHUNK_RE = re.compile(r'["\']([A-Za-z0-9_\-./]{2,100}?[0-9a-f]{6,8}\.js)["\']')
SECRET_PATTERNS = [
    ("private_key", re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
    ("aws_ak", re.compile(r'AKIA[0-9A-Z]{16}')),
    ("aliyun_ak", re.compile(r'LTAI[0-9A-Za-z]{12,}')),
    ("akid", re.compile(r'AKID[A-Za-z0-9]{10,}')),
    ("jwt", re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.')),
    ("ak_sk_kv", re.compile(r'(?:access[_-]?key|secret[_-]?key|api[_-]?key|apikey|app[_-]?secret|client[_-]?secret|private[_-]?key|access[_-]?token)["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-/+=]{10,64})["\']', re.I)),
    ("internal_ip", re.compile(r'(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)')),
    # v0.4.93 확장(역량 영역 #12): 클라우드/서드파티 서비스 자격 증명과 고엔트로피 할당
    ("gcp_sa", re.compile(r'"type"\s*:\s*"service_account"|"private_key"\s*:\s*"-----BEGIN')),
    ("google_api_key", re.compile(r'AIza[0-9A-Za-z\-_]{35}')),
    ("stripe_live", re.compile(r'sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}')),
    ("sendgrid", re.compile(r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}')),
    ("github_pat", re.compile(r'ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{82}')),
    ("slack_token", re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}')),
    ("generic_secret_kv", re.compile(r'(?:password|passwd|pwd|secret|token|credential)s?["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-+/=!@#$%^&*]{12,})["\']', re.I)),
]

def secret_scan(text, src):
    hits = {}
    for label, pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            s = m.group(0)[:120]
            hits[label] = s
    if hits:
        emit({"type": "secrets", "source": src, "hits": hits,
              "note": "실제 자격 증명인지(인터페이스 호출/데이터 복호화 가능) 확인 후 보고 단계 올리고, 먼저 record_fact"})
    return len(hits)

def endpoint_scan(js, url):
    urls = []
    for m in URL_RE.findall(js):
        if m not in urls:
            urls.append(m)
        if len(urls) >= 30:
            break
    apis = []
    for m in API_RE.findall(js):
        if m not in apis:
            apis.append(m)
        if len(apis) >= 30:
            break
    routes = []
    for m in ROUTER_RE.findall(js):
        if m not in routes:
            routes.append(m)
        if len(routes) >= 20:
            break
    if urls or apis or routes:
        emit({"type": "endpoints", "url": url, "urls": urls, "api_paths": apis, "router_paths": routes})
    return len(urls) + len(apis) + len(routes)

def chunk_candidates(js, base):
    out = []
    for m in CHUNK_RE.findall(js):
        if m in out or len(out) >= 8:
            continue
        u = urllib.parse.urljoin(base, m)
        if u.startswith("http"):
            out.append(u)
    return out

def safe_name(src, i):
    # webpack:///./src/views/Login.vue -> src/views/Login.vue; 경로 탈출 방지, 길이 제한.
    p = urllib.parse.urlparse(src).path if "://" in src else src
    p = p.lstrip("/")
    p = re.sub(r"(\.\./)+", "_up/", p)
    parts = [re.sub(r'[<>:"|?*\x00-\x1f]', "_", seg) for seg in p.split("/") if seg and seg not in (".", "..")]
    name = os.path.join(*parts) if parts else ("file_%d" % i)
    if len(name) > 180:
        name = name[-180:]
    return "%04d_%s" % (i, name)

def write_sources(m, outdir, tag):
    sources = m.get("sources") or []
    contents = m.get("sourcesContent") or []
    written = 0
    vue = envf = 0
    for i, src in enumerate(sources):
        c = contents[i] if i < len(contents) and contents[i] else None
        low = src.lower()
        if low.endswith(".vue"):
            vue += 1
        if low.endswith(".env") or "config" in low and low.endswith((".ts", ".js")):
            envf += 1
        if c is None:
            continue
        rel = safe_name(src, i)
        path = os.path.join(outdir, tag, rel)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", errors="replace") as f:
                f.write(c)
            written += 1
            if written >= 300:
                break
        except OSError:
            continue
    return {"sources": len(sources), "with_content": sum(1 for c in contents if c), "written": written,
            "vue_files": vue, "env_or_config": envf}

def analyze_map(raw, js_url, map_url, outdir, tag):
    # 반환 (실제 적중, 키 적중 수): SPA fallback은 404 페이지에 200을 반환하므로 '도달 가능'≠'적중'.
    try:
        m = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        emit({"type": "sourcemap", "found": False, "js": js_url, "map_url": map_url,
              "note": "map에 도달했지만 JSON이 아님"})
        return False, 0
    if not isinstance(m, dict) or "sources" not in m:
        emit({"type": "sourcemap", "found": False, "js": js_url, "map_url": map_url,
              "note": "JSON이지만 sources 필드 없음"})
        return False, 0
    info = write_sources(m, outdir, tag)
    try:
        with open(os.path.join(outdir, tag, "__map__.json"), "wb") as f:
            f.write(raw)
    except OSError:
        pass
    emit({"type": "sourcemap", "found": True, "js": js_url, "map_url": map_url, **info,
          "dir": os.path.join(outdir, tag),
          "note": "CWE-540 소스코드 유출: sourcesContent가 원본 소스코드임; .vue/.env 개수는 위와 같음."
                  "실제 키 포함 시 critical 보고 가능; 소스 구조만 유출 시 high(L3) 보고"})
    n = secret_scan(raw.decode("utf-8", "replace"), "map:" + map_url)
    return True, n

def audit_js(url, outdir, seen_dirs):
    try:
        code, body, final = fetch(url)
    except Exception as e:
        emit({"type": "js", "url": url, "error": str(e)[:120]})
        return 0, []
    js = body.decode("utf-8", "replace")
    emit({"type": "js", "url": final, "status": code, "bytes": len(body)})
    hits = secret_scan(js, "js:" + final)
    n_ep = endpoint_scan(js, final)
    secrets_n = hits
    eps_n = 1 if n_ep else 0
    found = False
    total = hits
    m_smu = SMU_RE.search(js)
    tag = re.sub(r"[^A-Za-z0-9._-]", "_", urllib.parse.urlparse(final).path.replace("/", "_"))[-60:] or "js"
    if tag in seen_dirs:
        tag = tag + "_%d" % len(seen_dirs)
    seen_dirs.add(tag)
    if m_smu:
        mu = m_smu.group(1)
        if mu.startswith("data:application/json;base64,"):
            try:
                raw = base64.b64decode(mu.split(",", 1)[1])
                ok, total_s = analyze_map(raw, final, "(inline)", outdir, tag)
                total += total_s
                found = found or ok
            except Exception:
                pass
        else:
            map_url = urllib.parse.urljoin(final, mu)
            try:
                code, raw, _ = fetch(map_url, MAX_MAP_BYTES)
                if code == 200:
                    ok, total_s = analyze_map(raw, final, map_url, outdir, tag)
                    total += total_s
                    found = found or ok
                else:
                    emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                          "status": code})
            except Exception as e:
                emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                      "error": str(e)[:120]})
    if not found:
        map_url = final + ".map"
        try:
            code, raw, _ = fetch(map_url, MAX_MAP_BYTES)
            if code == 200:
                ok, total_s = analyze_map(raw, final, map_url, outdir, tag)
                total += total_s
                found = found or ok
            else:
                emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                      "status": code, "note": "sourceMappingURL 힌트 없음, <js>.map 대체 탐지"})
        except Exception as e:
            emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                  "error": str(e)[:120]})
    return (1 if found else 0), chunk_candidates(js, final), secrets_n + total, eps_n

MINI_EXT = (".js", ".json", ".wxml", ".wxss", ".wxs", ".html", ".ts", ".map", ".txt", ".yaml", ".yml")
MINI_PATTERNS = [
    ("app_secret", re.compile(r'(?i)(?:app[_-]?secret|appsecret)["\']?\s*[:=]\s*["\']([0-9a-f]{32})["\']')),
    ("wechat_appid", re.compile(r'wx[0-9a-f]{16}')),
    ("cloud_env", re.compile(r'(?i)\benv\s*:\s*["\']([a-zA-Z0-9][a-zA-Z0-9\-]{5,40})["\']')),
    ("cloud_fn", re.compile(r'wx\.cloud\.callFunction\s*\(\s*\{[^}]{0,200}?name\s*:\s*["\']([^"\']{1,80})["\']')),
    ("collection", re.compile(r'\.collection\s*\(\s*["\']([^"\']{1,80})["\']')),
    ("tencent_map_key", re.compile(r'[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}')),
    ("webhook", re.compile(r'https://(?:qyapi\.weixin\.qq\.com|oapi\.dingtalk\.com|open\.feishu\.cn|hooks\.slack\.com)/[^\s"\'<>]{4,200}')),
]
WX_URL_RE = re.compile(r'wx\.(request|uploadFile|downloadFile|connectSocket)\s*\(\s*\{[^}]{0,400}?url\s*:\s*["\']([^"\']{4,300})["\']', re.S)
WEBVIEW_RE = re.compile(r'<web-view[^>]+src=["\']([^"\']+)["\']', re.I)
SIGN_RE = re.compile(r'(?i)\b(sign|signature|hmac|md5|sha1|sha256|encrypt|decrypt)\b')

def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1

def _mask(s):
    s = (s or "").strip()
    if len(s) <= 8:
        return s[:2] + "***" if len(s) > 2 else "***"
    return s[:4] + "*" * min(24, len(s) - 8) + s[-4:]

def dir_audit(root, appid, outdir, do_osv=True):
    """디렉터리 모드: 디컴파일/언패킹 산출물을 스캔하고 report.json/endpoints.txt/secrets.txt 출력."""
    endpoints = []
    seen_ep = set()
    secrets = []
    seen_sec = set()
    cloud = {"env": [], "functions": [], "collections": []}
    sign_candidates = []
    routes = []
    files_scanned = 0

    def add_ep(method, url, rel, line):
        key = (method, url, rel, line)
        if key in seen_ep or len(endpoints) >= 1000:
            return
        seen_ep.add(key)
        endpoints.append({"method": method, "url": url, "file": rel, "line": line})

    def add_sec(typ, val, rel, line, ctx):
        key = (typ, val, rel, line)
        if key in seen_sec or len(secrets) >= 500:
            return
        seen_sec.add(key)
        secrets.append({"type": typ, "value": _mask(val), "file": rel, "line": line,
                        "context": (ctx or "")[:160]})

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in MINI_EXT:
                continue
            p = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(p) > 2_000_000:
                    continue
                text = open(p, "r", encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            files_scanned += 1
            rel = os.path.relpath(p, root).replace("\\", "/")
            for label, pat in SECRET_PATTERNS + MINI_PATTERNS:
                for m in pat.finditer(text):
                    val = m.group(0)
                    ctx = text[max(0, m.start() - 40):m.end() + 40].replace("\n", " ").replace(val, _mask(val))
                    add_sec(label, val, rel, _line_of(text, m.start()), ctx)
            for m in WX_URL_RE.finditer(text):
                add_ep("WX_" + m.group(1).upper(), m.group(2), rel, _line_of(text, m.start()))
            for m in WEBVIEW_RE.finditer(text):
                add_ep("WEBVIEW", m.group(1), rel, _line_of(text, m.start()))
            for m in URL_RE.finditer(text):
                add_ep("URL", m.group(0), rel, _line_of(text, m.start()))
            for m in API_RE.finditer(text):
                add_ep("PATH", m.group(1), rel, _line_of(text, m.start()))
            for label, pat in MINI_PATTERNS:
                if label == "cloud_env":
                    for m in pat.finditer(text):
                        v = m.group(1)
                        if v not in cloud["env"] and len(cloud["env"]) < 20:
                            cloud["env"].append(v)
                elif label == "cloud_fn":
                    for m in pat.finditer(text):
                        v = m.group(1)
                        if v not in cloud["functions"] and len(cloud["functions"]) < 100:
                            cloud["functions"].append(v)
                elif label == "collection":
                    for m in pat.finditer(text):
                        v = m.group(1)
                        if v not in cloud["collections"] and len(cloud["collections"]) < 100:
                            cloud["collections"].append(v)
            for m in SIGN_RE.finditer(text):
                if len(sign_candidates) >= 200:
                    break
                ctx = text[max(0, m.start() - 50):m.end() + 80].replace("\n", " ")
                sign_candidates.append({"keyword": m.group(1).lower(), "file": rel,
                                        "line": _line_of(text, m.start()), "context": ctx[:160]})
            if fn in ("app.json", "app-config.json"):
                try:
                    cfg = json.loads(text)
                    for pg in (cfg.get("pages") or []):
                        if pg not in routes:
                            routes.append(pg)
                    for sub in (cfg.get("subPackages") or cfg.get("subpackages") or []):
                        if isinstance(sub, dict):
                            rootp = (sub.get("root") or "").strip("/")
                            for pg in (sub.get("pages") or []):
                                full = (rootp + "/" + pg).strip("/") if rootp else pg
                                if full not in routes:
                                    routes.append(full)
                except Exception:
                    pass

    os.makedirs(outdir, exist_ok=True)
    report = {
        "appid": appid or "", "root": root, "files_scanned": files_scanned,
        "routes": routes[:500], "endpoints": endpoints, "secrets": secrets,
        "cloud": cloud, "sign_candidates": sign_candidates,
        "summary": {"routes": len(routes), "endpoints": len(endpoints),
                    "secrets": len(secrets), "cloud_env": len(cloud["env"]),
                    "cloud_functions": len(cloud["functions"]),
                    "collections": len(cloud["collections"]),
                    "sign_candidates": len(sign_candidates)},
    }
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    with open(os.path.join(outdir, "endpoints.txt"), "w", encoding="utf-8") as f:
        for e in endpoints:
            f.write("%s %s  # %s:%s\n" % (e["method"], e["url"], e["file"], e["line"]))
    with open(os.path.join(outdir, "secrets.txt"), "w", encoding="utf-8") as f:
        for s in secrets:
            f.write("%s %s  # %s:%s  %s\n" % (s["type"], s["value"], s["file"], s["line"], s["context"]))
    emit({"type": "miniapp_dir", "root": root, "files_scanned": files_scanned,
          "routes": len(routes), "endpoints": len(endpoints), "secrets": len(secrets),
          "cloud": cloud, "sign_candidates": len(sign_candidates), "out": outdir})
    if do_osv:
        osv_check(root)
    emit({"type": "summary", "mode": "dir", "out": outdir,
          "routes": len(routes), "endpoints": len(endpoints), "secrets": len(secrets),
          "next": "report.json/endpoints.txt/secrets.txt 저장 완료; 키는 먼저 record_fact로 유효성 검증,"
                  "인터페이스는 일괄 insert_assets(type=endpoint), 클라우드 환경/함수는 references/04에 따라 계속"})

def main():
    global UA_OVERRIDE
    args = sys.argv[1:]
    outdir = os.path.join(os.getcwd(), "jsmap")
    urls = []
    dirpath = ""
    appid = ""
    do_osv = True
    i = 0
    while i < len(args):
        if args[i] == "--out" and i + 1 < len(args):
            outdir = args[i + 1]
            i += 2
            continue
        if args[i] == "--ua" and i + 1 < len(args):
            UA_OVERRIDE = args[i + 1]
            i += 2
            continue
        if args[i] == "--dir" and i + 1 < len(args):
            dirpath = args[i + 1]
            i += 2
            continue
        if args[i] == "--appid" and i + 1 < len(args):
            appid = args[i + 1]
            i += 2
            continue
        if args[i] == "--no-osv":
            do_osv = False
            i += 1
            continue
        urls.append(args[i])
        i += 1
    if dirpath:
        if not os.path.isdir(dirpath):
            emit({"type": "summary", "error": "디렉터리가 존재하지 않음: %s" % dirpath})
            sys.exit(2)
        dir_audit(dirpath, appid, outdir, do_osv)
        return
    if not urls:
        emit({"type": "summary", "error": "URL이 주어지지 않음"})
        return
    os.makedirs(outdir, exist_ok=True)
    queue, fetched, seen_dirs = [], set(), set()
    queue.extend(urls[:6])
    maps = js_n = secrets_total = ep_total = 0
    html_urls = set(u for u in queue if not u.endswith(".js"))
    while queue and js_n < 12:
        url = queue.pop(0)
        if url in fetched:
            continue
        fetched.add(url)
        if url in html_urls or url.endswith((".html", ".htm")) or ".js" not in url:
            try:
                code, body, final = fetch(url)
            except Exception as e:
                emit({"type": "html", "url": url, "error": str(e)[:120]})
                continue
            html = body.decode("utf-8", "replace")
            emit({"type": "html", "url": final, "status": code, "bytes": len(body)})
            found = 0
            for m in SCRIPT_RE.findall(html) + PRELOAD_RE.findall(html):
                u = urllib.parse.urljoin(final, m)
                if u not in fetched and u not in queue and len(queue) < 14:
                    queue.append(u)
                    found += 1
            emit({"type": "html_scripts", "url": final, "queued": found})
            continue
        found_n, chunks, sec_n, ep_n = audit_js(url, outdir, seen_dirs)
        maps += found_n
        secrets_total += sec_n
        ep_total += ep_n
        js_n += 1
        for cu in chunks:
            if cu not in fetched and cu not in queue and len(queue) < 14:
                queue.append(cu)
    osv_check(outdir)
    emit({"type": "summary", "js_audited": js_n, "sourcemaps_found": maps,
          "secret_signals": secrets_total, "endpoint_signals": ep_total, "dir": outdir,
          "next": "sourcemap found=true인 사이트는 CWE-540으로 high 보고(실제 키 포함 시 critical);"
                  "인터페이스/라우트 목록은 record_fact 후 api-security-testing에 따라 계속"})

def osv_check(dirpath):
    """v0.4.93(역량 영역 #12): 복원된 소스코드의 package.json을 스캔하고 의존성 버전을 일괄 OSV 조회."""
    deps = []
    for root, _, files in os.walk(dirpath):
        for fn in files:
            if fn != "package.json":
                continue
            try:
                pkg = json.load(open(os.path.join(root, fn), encoding="utf-8"))
                for sec in ("dependencies", "devDependencies"):
                    for name, ver in (pkg.get(sec) or {}).items():
                        ver = str(ver).lstrip("^~>=< ")
                        if ver and ver[0].isdigit():
                            deps.append({"name": name, "version": ver})
            except Exception:
                continue
    deps = list({(d["name"], d["version"]): d for d in deps}.values())[:100]
    if not deps:
        return
    try:
        queries = [{"package": {"ecosystem": "npm", "name": d["name"], "version": d["version"]}} for d in deps]
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": queries}).encode(),
            headers={"Content-Type": "application/json"})
        r = json.load(urllib.request.urlopen(req, timeout=30))
        results = r.get("results", [])
    except Exception as e:
        emit({"type": "warn", "message": "OSV 조회 실패(주 흐름에 영향 없음): %s" % e})
        return
    hits = []
    for d, res in zip(deps, results):
        for v in (res.get("vulns") or [])[:5]:
            hits.append({"package": d["name"], "version": d["version"],
                         "id": v.get("id"), "summary": (v.get("summary") or v.get("details") or "")[:120]})
    if hits:
        emit({"type": "osv_vulns", "count": len(hits), "hits": hits[:20],
              "note": "의존성 버전이 OSV 알려진 취약점과 일치 — 컴포넌트가 대상 런타임에서 실제 도달 가능한지 확인한 뒤 알려진 취약점 경로로 보고; 먼저 record_fact"})
    else:
        emit({"type": "osv_clean", "checked": len(deps), "note": "의존성 목록이 OSV 알려진 취약점과 일치하지 않음"})

if __name__ == "__main__":
    main()
`

// ensureJsAuditScript는 감사 스크립트를 멱등적으로 디스크에 기록하며, 실패하면 빈 문자열을 반환한다(호출 측은 모델이 직접 작성하는 것으로 대체).
func (t *ToolSet) ensureJsAuditScript() string {
	if strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	// 매번 덮어쓰며, 같은 이름의 기존 파일을 재사용하지 않습니다(이유는 ensureProbeScript와 같음).
	p := filepath.Join(t.runDir, jsAuditScriptName)
	if err := os.WriteFile(p, []byte(jsAuditScript), 0o755); err != nil {
		return ""
	}
	return p
}

// jsAudit SPA/webpack 소스 코드 유출 감사: 진입 URL을 주면 바로 실행 가능한 명령 하나를 반환합니다.
func (t *ToolSet) jsAudit() actool.CoreTool {
	return readTool(
		"js_audit",
		"SPA/webpack 프런트엔드 소스 유출 감사(Vue/React 단일 페이지 앱 필수 실행): 진입 URL(HTML 또는 JS)을 제공하세요,"+
			"스크립트가 <script>와 chunk를 자동 추출하고 sourceMappingURL과 <js>.map을 검사하며 폴백 탐지,"+
			"sourcesContent 원본 소스 코드를 복원해 디스크에 저장하고, 키(AK/SK/개인 키/JWT/내부 네트워크 대역)를 스캔해 추출"+
			"인터페이스 및 라우팅 목록. 이 도구는 하나의 명령을 반환하며, Bash에 전달해 실행하면 됩니다(트래픽 기록/승인은 평소대로 적용됩니다).\n"+
			"결론 기준: sourcemap 적중=CWE-540 소스 코드 유출 high(L3); 실제 자격 증명 복원=critical;"+
			"인터페이스/라우트 목록 record_fact 후 api-security-testing에 따라 계속합니다.",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "진입 URL 목록(1-6개: 진입 HTML 또는 특정 .js 파일)",
			},
			"user_agent": str("사용자 정의 User-Agent(선택 사항, 생략하면 플랫폼 기본 Chrome/131 Windows 사용. User-Agent만 교체하며 Accept/Accept-Language/Accept-Encoding은 원래 값 유지; 인쇄 가능한 ASCII만 허용, ≤1024 바이트)"),
		}, "urls"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs      []string `json:"urls"`
				UserAgent string   `json:"user_agent"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("파라미터 파싱 실패: " + err.Error()), nil
			}
			ua, uaErr := normalizeToolUserAgent(a.UserAgent)
			if uaErr != nil {
				return actool.Errorf(uaErr.Error()), nil
			}
			urls := make([]string, 0, len(a.URLs))
			seen := map[string]bool{}
			for _, u := range a.URLs {
				u = strings.TrimSpace(u)
				if u == "" || seen[u] || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
					continue
				}
				seen[u] = true
				urls = append(urls, u)
				if len(urls) >= 6 {
					break
				}
			}
			if len(urls) == 0 {
				return actool.Errorf("urls에는 유효한 http(s) 절대 주소가 최소 하나 있어야 합니다"), nil
			}
			script := t.ensureJsAuditScript()
			if script == "" {
				return actool.Errorf("js_audit 비활성화: 이번 run에 사용 가능한 작업 디렉터리가 없습니다"), nil
			}
			quoted := make([]string, len(urls))
			for i, u := range urls {
				quoted[i] = quoteShell(u)
			}
			out := filepath.Join(t.runDir, "jsmap")
			cmd := fmt.Sprintf("python3 %s --out %s %s", script, out, strings.Join(quoted, " "))
			if ua != "" {
				cmd = fmt.Sprintf("python3 %s --out %s --ua %s %s", script, out, quoteShell(ua), strings.Join(quoted, " "))
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"count":         len(urls),
				"note": "각 줄에 JSON 이벤트 하나를 출력합니다(html/js/sourcemap/secrets/endpoints/warn/summary)." +
					"sourcemap found=true → CWE-540: 복원된 소스 코드가 --out 디렉터리에 기록되고, save_evidence 후 high로 보고됨;" +
					"secrets에 실제 자격 증명이 있음 → critical; endpoints는 평소대로 record_fact하고 api-security-testing에 따라 계속합니다.",
			})
		})
}
