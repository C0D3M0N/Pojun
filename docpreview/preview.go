// Package docpreview는 작업에서 수집한 Office / PDF 문서를 샘플링해 이미지로 렌더링합니다:
// Office(doc/xls/ppt/csv)는 먼저 LibreOffice를 거쳐 PDF로 변환한 뒤, poppler의 pdftoppm을 사용합니다
// 앞 N페이지를 JPEG로 렌더링합니다. 무상태 변환만 수행하며, DB 저장/대기열 추가는 호출자가 담당합니다.
package docpreview

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrSofficeMissing / ErrPdftoppmMissing를 통해 호출자는 '의존성이 설치되지 않음'과 '문서가 손상됨'을 구분할 수 있습니다.
var (
	ErrSofficeMissing  = errors.New("LibreOffice(soffice)가 설치되지 않음")
	ErrPdftoppmMissing = errors.New("poppler-utils(pdftoppm)가 설치되지 않았습니다")
)

// DefaultPages는 문서당 샘플링 페이지 수 상한이다.
const DefaultPages = 3

// 단일 변환 시간 상한: LibreOffice 콜드 스타트 + 대용량 문서는 느릴 수 있지만 무한정 걸려 있을 수는 없습니다.
const convertTimeout = 120 * time.Second

// KindFor는 확장자로 문서 유형을 판단합니다; 빈 문자열을 반환하면 미리보기를 지원하지 않음을 뜻합니다.
// Kubernetes와 무관; 명명은 server의 artifact kind에 맞춤: document/spreadsheet/
// presentation/pdf。
func KindFor(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".doc", ".docx", ".odt", ".rtf":
		return "document"
	case ".xls", ".xlsx", ".ods", ".csv":
		return "spreadsheet"
	case ".ppt", ".pptx", ".odp":
		return "presentation"
	case ".pdf":
		return "pdf"
	}
	return ""
}

// Supports는 해당 파일의 미리보기 생성 가능 여부를 보고합니다.
func Supports(name string) bool { return KindFor(name) != "" }

// Generate는 src를 outDir/page-1.jpg...로 렌더링하며, 최대 maxPages페이지까지 처리하고 실제 페이지 수를 반환합니다.
// outDir이 생성됩니다(이미 존재하면 동일 이름 페이지 파일을 덮어씀); 임시 파일은 자동 정리됩니다.
func Generate(ctx context.Context, src, outDir string, maxPages int) (int, error) {
	if maxPages <= 0 {
		maxPages = DefaultPages
	}
	if st, err := os.Stat(src); err != nil || !st.Mode().IsRegular() {
		return 0, fmt.Errorf("원본 파일을 읽을 수 없음")
	}
	if !Supports(src) {
		return 0, fmt.Errorf("지원하지 않는 파일 형식: %s", filepath.Ext(src))
	}
	tmp, err := os.MkdirTemp("", "pojun-preview-")
	if err != nil {
		return 0, fmt.Errorf("임시 디렉터리 생성: %w", err)
	}
	defer os.RemoveAll(tmp)

	pdf := src
	if KindFor(src) != "pdf" {
		pdf, err = officeToPDF(ctx, src, tmp)
		if err != nil {
			return 0, err
		}
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, fmt.Errorf("미리보기 디렉터리 생성: %w", err)
	}
	// 이전 페이지 파일을 지워 재시도 후 불필요한 페이지가 남지 않도록 합니다.
	if olds, _ := filepath.Glob(filepath.Join(outDir, "page-*.jpg")); len(olds) > 0 {
		for _, f := range olds {
			_ = os.Remove(f)
		}
	}
	return pdfToJPEGs(ctx, pdf, outDir, maxPages)
}

// officeToPDF는 LibreOffice headless로 PDF를 변환합니다. UserInstallation을 격리해 동시 실행을 방지합니다.
// 같은 사용자 profile을 두고 경쟁하며, HOME도 임시 디렉터리로 지정해 서비스 사용자 홈에 파일이 쓰이지 않게 한다.
func officeToPDF(ctx context.Context, src, tmp string) (string, error) {
	bin, err := findSoffice()
	if err != nil {
		return "", err
	}
	profile := filepath.ToSlash(filepath.Join(tmp, "lo-profile"))
	profileURL := "file://" + profile
	if !strings.HasPrefix(profile, "/") {
		profileURL = "file:///" + profile // Windows: file:///C:/...
	}
	runCtx, cancel := context.WithTimeout(ctx, convertTimeout)
	defer cancel()
	args := []string{
		"--headless", "--norestore", "--nologo", "--nolockcheck", "--nodefault",
		"-env:UserInstallation=" + profileURL,
		"--convert-to", "pdf", "--outdir", tmp, src,
	}
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = append(os.Environ(), "HOME="+tmp)
	// cwd는 접근 가능한 디렉터리여야 합니다: soffice 래퍼 스크립트는 시작 시 디렉터리로 cd해 돌아갑니다(예: root로
	// /root에서 시작한 뒤 sudo -u pojun으로 실행하면 pojun이 /root에 들어갈 권한이 없어 바로 실패).
	cmd.Dir = tmp
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("LibreOffice 변환 시간 초과(%s)", convertTimeout)
		}
		if msg != "" {
			return "", fmt.Errorf("LibreOffice 변환 실패: %v(%s)", runErr, msg)
		}
		return "", fmt.Errorf("LibreOffice 변환 실패: %v", runErr)
	}
	matches, _ := filepath.Glob(filepath.Join(tmp, "*.pdf"))
	if len(matches) == 0 {
		return "", fmt.Errorf("LibreOffice가 PDF를 생성하지 않았습니다")
	}
	// 동일 이름 PDF 우선, 없으면 첫 번째 선택(LibreOffice가 파일명을 정리할 수 있음).
	want := strings.TrimSuffix(filepath.Base(src), filepath.Ext(src)) + ".pdf"
	for _, m := range matches {
		if strings.EqualFold(filepath.Base(m), want) {
			return m, nil
		}
	}
	return matches[0], nil
}

// pdfToJPEGs는 렌더링 전 maxPages 페이지. 출력 페이지 파일명은 page-1.jpg...로 정규화해 피한다
// pdftoppm이 총 페이지 수에 맞춰 0을 채워(page-01.jpg) 프런트엔드의 URL 조합이 불안정해진다.
//
// pdftoppm은 outDir 내부의 임시 하위 디렉터리에 먼저 쓴 뒤 rename합니다: /tmp와 데이터 디스크는 흔히 같은
// 파일 시스템에서 장치 간 rename은 EXDEV로 실패한다(Kali 실측).
func pdfToJPEGs(ctx context.Context, pdf, outDir string, maxPages int) (int, error) {
	bin, err := findPdftoppm()
	if err != nil {
		return 0, err
	}
	stage, err := os.MkdirTemp(outDir, ".stage-")
	if err != nil {
		return 0, fmt.Errorf("미리보기 스테이징 디렉터리 생성: %w", err)
	}
	defer os.RemoveAll(stage)
	prefix := filepath.Join(stage, "page")
	runCtx, cancel := context.WithTimeout(ctx, convertTimeout)
	defer cancel()
	args := []string{
		"-jpeg", "-jpegopt", "quality=82", "-r", "110", "-scale-to", "1600",
		"-f", "1", "-l", strconv.Itoa(maxPages), pdf, prefix,
	}
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Dir = stage
	out, runErr := cmd.CombinedOutput()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return 0, fmt.Errorf("PDF 렌더링 시간 초과(%s)", convertTimeout)
	}
	if runErr != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if msg != "" {
			return 0, fmt.Errorf("PDF 렌더링 실패: %v(%s)", runErr, msg)
		}
		return 0, fmt.Errorf("PDF 렌더링 실패: %v", runErr)
	}
	files, _ := filepath.Glob(prefix + "-*.jpg")
	if len(files) == 0 {
		return 0, fmt.Errorf("PDF가 페이지 이미지를 생성하지 못함 (파일이 암호화되었거나 손상되었을 수 있음)")
	}
	sort.Slice(files, func(i, j int) bool {
		return pageNo(files[i]) < pageNo(files[j])
	})
	if len(files) > maxPages {
		files = files[:maxPages]
	}
	for i, f := range files {
		dst := filepath.Join(outDir, fmt.Sprintf("page-%d.jpg", i+1))
		if err := os.Rename(f, dst); err != nil {
			return 0, fmt.Errorf("미리보기 페이지 쓰기: %w", err)
		}
		_ = os.Chmod(dst, 0o644) // maint가 root로 실행될 때도 서비스 사용자가 읽을 수 있어야 합니다
	}
	return len(files), nil
}

func pageNo(path string) int {
	base := strings.TrimSuffix(filepath.Base(path), ".jpg")
	i := strings.LastIndex(base, "-")
	if i < 0 {
		return 0
	}
	n, _ := strconv.Atoi(base[i+1:])
	return n
}

func findSoffice() (string, error) {
	if p, err := lookFirst([]string{"soffice", "libreoffice"},
		`C:\Program Files\LibreOffice\program\soffice.exe`,
		`C:\Program Files (x86)\LibreOffice\program\soffice.exe`,
		"/Applications/LibreOffice.app/Contents/MacOS/soffice",
	); err == nil {
		return p, nil
	}
	return "", ErrSofficeMissing
}

func findPdftoppm() (string, error) {
	if p, err := lookFirst([]string{"pdftoppm"},
		`C:\Program Files\poppler\Library\bin\pdftoppm.exe`,
		`C:\Program Files\poppler\bin\pdftoppm.exe`,
		"/opt/homebrew/bin/pdftoppm",
	); err == nil {
		return p, nil
	}
	return "", ErrPdftoppmMissing
}

// lookFirst는 먼저 PATH를 조회한 뒤 일반적인 설치 경로를 조회합니다(Windows/macOS의 GUI 설치 프로그램은 보통
// PATH를 변경하지 않음).
func lookFirst(names []string, candidates ...string) (string, error) {
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("not found")
}

// Available은 두 종속성이 모두 갖춰졌는지 보고한다(호스트 환경 페이지/문제 해결용).
func Available() (soffice, pdftoppm bool) {
	_, err1 := findSoffice()
	_, err2 := findPdftoppm()
	return err1 == nil, err2 == nil
}
