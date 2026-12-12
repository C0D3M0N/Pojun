package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// miniapp_audit(v0.4.99): 위챗 미니프로그램 언팩 산출물 정적 감사.
//
// js_audit와 동일한 내장 Python 스크립트를 공유합니다(js_audit.py의 --dir 분기),
// 스캔 규칙은 복사하지 않음; 도구 자체는 경로 검증과 명령 조립만 하고 실제 스캔은 Bash에 맡깁니다.
// 이렇게 하면 js_audit의 DB schema를 바꾸지 않고(기존 DB의 required는 자동으로 완화되지 않음),
// 또한 worker/pentest가 “미니프로그램 디렉터리 감사” 진입점을 직접 볼 수 있게 합니다.
func (t *ToolSet) miniappAudit() actool.CoreTool {
	return readTool(
		"miniapp_audit",
		"WeChat 미니프로그램 언패킹 산출물 정적 감사(완전 로컬, 요청 미전송; OSV 의존성 조회 제외):"+
			"인터페이스/도메인, 하드코딩된 키(AppSecret/AK/SK/JWT/AES/지도 key), 클라우드 개발 env/클라우드 함수/컬렉션을 스캔하며,"+
			"서명 후보, 페이지 라우트, sourceMap 및 의존성 취약점. 압축 해제 디렉터리를 입력하세요(보통 <taskRoot>/miniapp/<appid>/source)."+
			"Bash에 실행할 명령 하나를 반환합니다; report.json / endpoints.txt / secrets.txt를 출력합니다(키 마스킹).",
		obj(map[string]any{
			"dir":   str("압축 해제 산출물 디렉터리: 이번 run 디렉터리 기준 상대 경로 또는 작업 루트 내 절대 경로(일반적으로 <taskRoot>/miniapp/<appid>/source)"),
			"appid": str("미니 프로그램 AppID(선택 사항, 보고서 표시에만 사용; WeChat 계정 wxid는 전달하지 마세요)"),
			"osv":   map[string]any{"type": "boolean", "description": "OSV 의존성 취약점 조회 여부(기본 true)"},
		}, "dir"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir   string `json:"dir"`
				AppID string `json:"appid"`
				OSV   *bool  `json:"osv"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("파라미터 파싱 실패: " + err.Error()), nil
			}
			dir := strings.TrimSpace(a.Dir)
			if dir == "" {
				return actool.Errorf("dir은 비어 있을 수 없습니다"), nil
			}
			if strings.TrimSpace(t.runDir) == "" {
				return actool.Errorf("miniapp_audit가 활성화되지 않았습니다: 이번 run에는 사용 가능한 작업 디렉터리가 없습니다"), nil
			}
			runDir := t.runDir
			taskRoot := runDir
			// worker의 runDir은 tasks/<id>/i<N> 형식이며, 작업 루트는 그 상위 디렉터리다.
			if ok, _ := regexp.MatchString(`^i[0-9]+$`, filepath.Base(runDir)); ok {
				taskRoot = filepath.Dir(runDir)
			}
			abs := dir
			if !filepath.IsAbs(abs) {
				abs = filepath.Join(runDir, abs)
			}
			abs = filepath.Clean(abs)
			if resolved, err := filepath.EvalSymlinks(abs); err == nil {
				abs = resolved
			}
			if resolved, err := filepath.EvalSymlinks(taskRoot); err == nil {
				taskRoot = resolved
			}
			rel, err := filepath.Rel(taskRoot, abs)
			if err != nil || strings.HasPrefix(rel, "..") {
				return actool.Errorf(fmt.Sprintf("dir이 작업 디렉터리 범위를 벗어남: %s", a.Dir)), nil
			}
			info, err := os.Stat(abs)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("디렉터리가 존재하지 않거나 읽을 수 없습니다: %v", err)), nil
			}
			if !info.IsDir() {
				return actool.Errorf(fmt.Sprintf("dir이 디렉터리가 아닙니다: %s", a.Dir)), nil
			}
			script := t.ensureJsAuditScript()
			if script == "" {
				return actool.Errorf("miniapp_audit 미활성화: 스크립트 디스크 기록 실패"), nil
			}
			out := filepath.Join(runDir, "miniapp-audit")
			cmd := fmt.Sprintf("python3 %s --dir %s --out %s", script, quoteShell(abs), quoteShell(out))
			if appid := strings.TrimSpace(a.AppID); appid != "" {
				cmd += " --appid " + quoteShell(appid)
			}
			if a.OSV != nil && !*a.OSV {
				cmd += " --no-osv"
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"dir":           abs,
				"out":           out,
				"note": "순수 로컬 스캔; report.json에는 routes/endpoints/secrets/cloud/sign_candidates/summary가 포함됩니다." +
					"키는 먼저 record_fact로 유효성 검증, API에서 일괄 insert_assets(type=endpoint)," +
					"클라우드 환경/함수는 mini-program skill의 references/04에 따라 계속합니다.",
			})
		})
}
