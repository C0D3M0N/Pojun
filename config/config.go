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

// OASTConfig 是带外回调检测（OAST）的配置段。
type OASTConfig struct {
	// Enabled 开启 HTTP 回调监听器。默认关闭；开启后只绑 loopback
	// （listen_addr），公网可达性由操作员用隧道/端口转发自行解决。
	Enabled bool `json:"enabled"`
	// ListenAddr 监听地址，只接受 loopback 主机（默认 127.0.0.1:16515）。
	ListenAddr string `json:"listen_addr"`
	// ExternalBase 外部可达的回调基地址（例如隧道的 https 端点）。为空时
	// 铸造的回调 URL 指向 loopback 监听器，仅同机测试可用。
	ExternalBase string `json:"external_base"`
	// Zone 可选：设置后额外铸造 host 形态回调（token.zone），适配只需要
	// 主机名的 payload。不启动 DNS 监听，需操作员把泛域名指向隧道。
	Zone string `json:"zone"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database   `json:"database"`
	SkillDir string     `json:"skill_dir"`
	OAST     OASTConfig `json:"oast"`
	Egress   Egress     `json:"egress"`
}

// Egress 是出口相关的文件级配置。LLM 等其余出口策略仍走应用内设置，
// 这里只放必须在进程启动前生效的透明代理转发（出站身份隐藏）配置。
type Egress struct {
	Transparent Transparent `json:"transparent"`
}

// Transparent 是透明代理转发的配置（对应 egress.transparent 段）。
// 字段语义与 server 侧 egress.TransparentConfig 一一对应；本包只做 JSON
// 形状，不做校验（校验在 egress 包 Open 时完成，fail-closed）。
type Transparent struct {
	// Enabled 开启透明代理转发（默认 false）。开启后 Linux 上裸 socket 与 DNS
	// 也被强截进代理链；Windows/macOS 退化为 SOCKS5 模式。
	Enabled bool `json:"enabled"`
	// ListenSocks5 本地 SOCKS5 监听地址（默认 127.0.0.1:1080）。
	ListenSocks5 string `json:"listen_socks5"`
	// ListenTCP 透明 TCP REDIRECT 监听地址（默认 127.0.0.1:1081，仅 Linux）。
	ListenTCP string `json:"listen_tcp"`
	// ListenDNS DNS 转发 UDP 监听地址（默认 127.0.0.1:1053）。
	ListenDNS string `json:"listen_dns"`
	// Upstream 上游代理链入口 socks5://[user:pass@]host:port。mihomo 本机
	// mixed-port 可填 "mihomo"（server 启动时解析为当前端口）或直接写
	// socks5://127.0.0.1:<port>；也可指向外部 socks5 服务器。
	Upstream string `json:"upstream"`
	// RemoteDNS 远端 DNS 服务器 host:port（默认 1.1.1.1:53，可填域名）。
	RemoteDNS string `json:"remote_dns"`
	// NetNS 可选：iptables 规则应用到的网络命名空间（Linux，空=本机）。
	NetNS string `json:"netns"`
	// ApplyIPTables 是否由平台自动挂载/清理 REDIRECT 规则（默认 false；关闭时
	// 启动日志打印等效规则供手工执行）。仅 Linux 生效。
	ApplyIPTables bool `json:"apply_iptables"`
	// ExcludeCIDRs REDIRECT 豁免网段（默认回环 + RFC1918 私网；全量强截时显式配 []）。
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
// configErrOnce 保证配置解析错误只报一次：Load 会被多处高频调用，重复刷日志没意义。
var configErrOnce sync.Once

func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	if err := json.Unmarshal(b, &c); err != nil {
		// 静默回退默认值会让操作员完全无感；记一次日志，仍返回零值。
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
