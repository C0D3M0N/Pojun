// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// OASTConfig는 대역 외 콜백 감지(OAST)의 설정 섹션이다.
type OASTConfig struct {
	// Enabled는 HTTP 콜백 리스너를 켭니다. 기본은 꺼짐; 켜면 loopback에만 바인드합니다
	// (listen_addr), 공인망 접근성은 운영자가 터널/포트 포워딩으로 직접 해결합니다.
	Enabled bool `json:"enabled"`
	// ListenAddr는 수신 주소이며 loopback 호스트만 허용합니다(기본 127.0.0.1:16515).
	ListenAddr string `json:"listen_addr"`
	// ExternalBase 외부에서 접근 가능한 콜백 기본 주소(예: 터널의 https 엔드포인트). 비어 있으면
	// 생성된 콜백 URL은 loopback 리스너를 가리키며, 같은 머신 테스트에서만 사용할 수 있습니다.
	ExternalBase string `json:"external_base"`
	// Zone은 선택 사항: 설정하면 host 형태 콜백(token.zone)을 추가로 발급하여, 필요한 경우에만 대응
	// 호스트명의 payload. DNS 리스너를 시작하지 않으며, 운영자가 와일드카드 도메인을 터널로 지정해야 합니다.
	Zone string `json:"zone"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database   `json:"database"`
	SkillDir string     `json:"skill_dir"`
	OAST     OASTConfig `json:"oast"`
	Egress   Egress     `json:"egress"`
}

// Egress는 아웃바운드 관련 파일 수준 구성입니다. LLM 등 나머지 아웃바운드 정책은 계속 앱 내 설정을 따르며,
// 여기에는 프로세스 시작 전에 적용되어야 하는 투명 프록시 포워딩(아웃바운드 신원 숨김) 설정만 둡니다.
type Egress struct {
	Transparent Transparent `json:"transparent"`
}

// Transparent는 투명 프록시 포워딩 설정입니다(egress.transparent 섹션에 대응).
// 필드 의미는 server 측 egress.TransparentConfig와 1:1 대응; 이 패키지는 JSON만 처리
// 형태만 따르고 검증은 하지 않음(검증은 egress 패키지 Open 시 완료, fail-closed).
type Transparent struct {
	// Enabled는 투명 프록시 포워딩을 활성화합니다(기본 false). 활성화하면 Linux에서 베어 socket과 DNS
	// 프록시 체인에 강제로 끼워지기도 한다; Windows/macOS에서는 SOCKS5 모드로 퇴화한다.
	Enabled bool `json:"enabled"`
	// ListenSocks5 로컬 SOCKS5 수신 주소(기본 127.0.0.1:1080).
	ListenSocks5 string `json:"listen_socks5"`
	// ListenTCP 투명 TCP REDIRECT 수신 주소(기본 127.0.0.1:1081, Linux 전용).
	ListenTCP string `json:"listen_tcp"`
	// ListenDNS DNS 전달 UDP 수신 주소(기본값 127.0.0.1:1053).
	ListenDNS string `json:"listen_dns"`
	// Upstream 업스트림 프록시 체인 진입점 socks5://[user:pass@]host:port. mihomo 로컬
	// mixed-port에는 "mihomo"(server 시작 시 현재 포트로 해석)를 넣거나 직접
	// socks5://127.0.0.1:<port>; 외부 socks5 서버를 가리킬 수도 있습니다.
	Upstream string `json:"upstream"`
	// RemoteDNS 원격 DNS 서버 host:port(기본값 1.1.1.1:53, 도메인 입력 가능).
	RemoteDNS string `json:"remote_dns"`
	// NetNS 선택 사항: iptables 규칙이 적용될 네트워크 네임스페이스(Linux, 비어 있음=로컬).
	NetNS string `json:"netns"`
	// ApplyIPTables가 플랫폼에 의해 REDIRECT 규칙을 자동 마운트/정리하는지 여부(기본 false; 꺼져 있을 때
	// 시작 로그에 수동 실행용 동등 규칙을 출력). Linux에서만 적용됩니다.
	ApplyIPTables bool `json:"apply_iptables"`
	// ExcludeCIDRs REDIRECT 예외 네트워크(기본값 루프백 + RFC1918 사설망; 전체 강제 차단 시 명시적으로 [] 설정).
	ExcludeCIDRs []string `json:"exclude_cidrs"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env POJUN_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("POJUN_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
// configErrOnce는 구성 파싱 오류를 한 번만 보고하도록 보장합니다: Load는 여러 곳에서 자주 호출되므로 로그를 반복해서 남기는 것은 의미가 없습니다.
var configErrOnce sync.Once

func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	if err := json.Unmarshal(b, &c); err != nil {
		// 기본값으로 조용히 폴백하면 운영자는 전혀 알 수 없다; 로그를 한 번 남기고 여전히 제로 값을 반환한다.
		configErrOnce.Do(func() {
			log.Printf("[config] 구성 파일 %s 파싱에 실패하여 기본값으로 되돌렸습니다: %v", Path(), err)
		})
		return Config{}
	}
	return c
}

// SkillDir returns the skill root directory with precedence:
//
//	env POJUN_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("POJUN_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PostgresDSN resolves the connection string with precedence:
//
//	env POJUN_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("POJUN_PG_DSN")); v != "" {
		return v, "환경 변수 POJUN_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "구성 파일 " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "구성 파일 " + Path() + " (database 필드)", nil
	}
	return "", "", fmt.Errorf("데이터베이스 구성을 찾을 수 없습니다: 환경 변수 POJUN_PG_DSN이 설정되지 않았고, 구성 파일 %s에 database(dsn 또는 host/user/dbname)가 제공되지 않았습니다. 해당 구성 파일을 생성하거나 환경 변수를 설정한 후 다시 시도하세요", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// String is a redacted view of the resolved DSN (password masked) for logging.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return fmt.Sprintf("%s", u.String())
}
