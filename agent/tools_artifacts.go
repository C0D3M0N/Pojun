package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// ArtifactRecorder는 host(server)가 구현합니다: 경로 경계와 한도를 검증하고 작업 첨부로 복사
// 디렉터리 및 DB 저장. agent는 "작업 디렉터리 안의 파일을 넘기는" 일만 맡고, 첨부 저장소에 직접 쓰지 않는다.
type ArtifactRecorder interface {
	RecordArtifact(taskID, findingID int64, runDir, relPath, name, kind, sourceURL, note string) (*db.TaskArtifact, error)
}

// ListTaskArtifacts는 host가 주입한 첨부 목록 읽기입니다(agent 도구용). nil = 사용 불가.
var ListTaskArtifacts func(taskID string) ([]db.TaskArtifact, error)

// TaskArtifactQuota는 host가 주입한 할당량 읽기(#50): list_artifacts 출력에 함께 반환
// 사용량/상한, 모델이 save_evidence가 한도에 도달하기 전에 남은 공간을 알고, 도달 후에는 사실대로 보고할 수 있게 한다.
var TaskArtifactQuota func(taskID string) (count int, bytes int64, maxCount int, maxBytes int64)

// FindingTaskID는 host에 의해 주입됨: 취약점 ID로 소속 작업을 역조회(v0.4.20).
// reporter의 chat 도구 집합에는 작업 컨텍스트가 없어, 모델이 finding_id를 전달해 작업을 찾습니다.
var FindingTaskID func(findingID int64) (string, error)

// artifactGuidance는 worker system prompt에 주입: 스크린샷과 증거 보관의 시점 규율
// (v0.5.0). 보고서가 "사진이 있다"고 하려면 worker가 정확한 시점에 스크린샷을 찍어 등록해야 합니다.
const artifactGuidance = `

━━ 증거 첨부(스크린샷 / 데이터 샘플 / 로그)━━
취약점을 확인하거나 핵심 증거를 확보한 후, **결론을 입증할 수 있는 원본 자료**를 작업 첨부로 등록하세요:
- 스크린샷: browser/playwright 도구로 대상 페이지에 접속해 스크린샷을 찍거나(로그인 후 데이터 목록, 백오피스 화면, IDOR 권한 우회 페이지, 업로드/다운로드 결과, 명령 출력 페이지), chromium headless로 대체하세요:
  ` + "`chromium --headless --disable-gpu --screenshot=<작업 디렉터리 내 경로>.png --window-size=1440,900 '<URL>'`" + `
  스크린샷 후 save_evidence로 등록하고, note에 "어떤 시스템의 어떤 페이지이며 무엇을 증명하는지"를 명확히 작성하세요 (이것이 보고서 그림 캡션입니다).
- 데이터 샘플 (v0.4.34 평문 보존 정책): 우리는 제1자로서 제1수로 공식에 제출하므로, **증거는 원본 그대로 보존해야 하며 어떤 필드도 마스킹/블러/덧칠/덮어쓰기를 금지합니다** (주민등록번호, 얼굴, 휴대폰 번호, 계정, 패스워드, 자격증명 등 전부 평문 유지) — 마스킹은 추적과 취약점 판정을 훼손합니다. 데이터 샘플은 증명에 충분한 행 수를 유지할 것을 권장합니다 (예: 처음 100건 또는 모든 핵심 필드 포함); 핵심 데이터셋(내보낸 CSV/JSON/Excel)은 전체를 작업 디렉터리에 저장하고 첨부로 등록할 수 있습니다 (작업 첨부 상한 300건/500MB에 유의, 초과 시 핵심 샘플+목록을 우선 보존).
- **평문은 필수 요건입니다**: reporter가 보고서를 작성하고 worker가 fact/evidence를 작성할 때 실제 데이터 원값을 인용해야 하며(필드 값 발췌 가능), "***" 마스킹으로 대체해서는 안 됩니다; 기밀인 것은 플랫폼 자체의 LLM/FOFA key 등 운영 구성이며 대상 데이터가 아닙니다.
- **데이터셋은 반드시 저장해야 합니다 (v0.4.41)**: 미인가 데이터 인터페이스를 확인한 후, 【전체 원본 응답】을 이 인텐트의 작업 디렉터리에 저장하고 (curl -o dataset.json; 20MB 초과 시 페이지/시간 구간별로 여러 파일로 나누어 받거나 gzip 압축), save_evidence에 kind=data로 등록하세요 — note에 레코드 수, 필드 목록, 시간 범위를 명확히 작성하세요. 이전처럼 몇 개 샘플만 캡처하고 전체를 저장하지 않는 방식은 폐기되었습니다: "데이터를 최대한 확보"란 바로 이러한 데이터셋 파일을 의미합니다. 보고서에서는 ![데이터셋](artifact:<id>)으로 인용하세요.
- 데이터 파일은 페이지의 「증거 첨부 → 데이터」 분류에서 【온라인 열람】이 가능합니다 (JSON/CSV는 자동으로 표로 변환), 더 이상 다운로드만 가능하지 않습니다.
- 로그/HTML/JSON: 명령 출력, 인터페이스 원본 응답, 페이지 소스를 .txt/.json/.html로 저장한 후 등록하세요.
- 각 취약점마다 최소 1장의 핵심 스크린샷을 등록하세요 (캡처 가능한 경우); 캡처할 수 없다면(브라우저 없음/비 HTTP) 건너뛰고 증거에 사유를 설명하되, 위조하지 마세요.
- 등록 시 finding_id를 전달하세요 (report_finding이 반환하는 독립 취약점 ID): 해당 취약점의 상세 페이지와 단일 취약점 보고서에만 이 그림이 표시됩니다; 작업 레벨 자료(대상 홈페이지 등)에는 전달하지 마세요.

━━ 스토리지 버킷 / 파일 읽기 / 업로드 유형 취약점: 사진이 곧 증거 ━━
"버킷을 확보했다 / 파일을 읽을 수 있다"고 쓰는 것만으로는 증명이 되지 않으며, **캡처한 파일 자체를 증거로 남겨야 합니다**:
1. bucket/인터페이스에서 핵심 파일 샘플 5–9개를 다운로드하세요 (사진 우선: 수금 영수증, 결재 문서, 비용 청구서, 채팅 스크린샷, 증명사진 등), 작업 디렉터리에 저장하세요 (파일명이 URL 인코딩된 경우 먼저 읽을 수 있는 이름으로 디코딩).
2. 표시 방식은 스스로 판단하세요 (**적게 이어붙이기, 비율 유지, 고화질**; 3×3 작은 칸 콜라주는 세부가 잘 안 보이므로 사용하지 마세요):
   - 1장이고 선명함 → 단일 이미지를 원본 해상도로 등록 (note에 bucket/경로 + 파일명 + 무엇을 증명하는지 명확히 작성).
   - 2장 → 나란히 이어붙여 1장으로 (각 장을 비율 유지하며 높이 1000으로 축소).
   - 3–4장 → 2×2로 이어붙여 1장으로 (각 장을 비율 유지하며 높이 800으로 축소).
   - 4장 초과 → 여러 콜라주 이미지로 분할 (각 이미지에 2–4장, 파일명 montage-1.png, montage-2.png…), "대량"임을 증명하려면 파일 목록을 한 장 추가 (.txt로 저장한 ls 출력).
   - 세로로 긴 스크린샷 (가로세로 비 < 1:1.6, 텍스트 위주) → 단독 등록 또는 2장 나란히, 콜라주 시 확대 등급(높이 1200) 사용, 작은 칸에 넣지 마세요.
   - 각 이미지 하단에 **실제 파일명 워터마크**를 겹치세요 (URL 인코딩 먼저 디코딩; 중국어 폰트는 ` + "`/usr/share/fonts/gongwen/仿宋_GB2312.ttf`" + `）：
   示例命令（2 张并排；3–4 张同理：两两 +append 后再 -append）：
font=/usr/share/fonts/gongwen/仿宋_GB2312.ttf
for f in a.jpg b.jpg; do
  label=$(basename "$f")
  magick "$f" -auto-orient -resize x1000     -gravity south -background '#000000a8' -splice 0x36     -fill white -pointsize 22 -font "$font"     -annotate +0+9 "$label" "wm_$(basename "$f")"
done
magick wm_a.jpg wm_b.jpg +append montage.png
   - 单图叠水印：
     ` + "`magick in.jpg -gravity south -background '#000000a8' -splice 0x36 -fill white -pointsize 22 -font /usr/share/fonts/gongwen/仿宋_GB2312.ttf -annotate +0+9 'filename.jpg' out.png`" + `
   - **모호하게/마스킹하지 말 것**(v0.4.34): 신분증, 얼굴, 휴대폰 번호, 자격 증명 등 민감 정보는 공식 검증 취약점 진위성의 핵심이므로 일괄 원본 그대로 등록; 오직 샘플 파일 자체가 너무 클 때만 원래 해상도로 압축(내용 변경 없음).
3. 등록 시 source_url(bucket의 객체 URL)과 finding_id를 포함; note에 샘플 수를 명확히. 보고서에서는 ![설명](artifact:<id>)로 참조, 캡션에 bucket/파일과 "샘플 N장"을 명확히.`

// saveEvidence는 작업 디렉터리의 파일을 작업 첨부 파일로 등록합니다.
func (t *ToolSet) saveEvidence() actool.CoreTool {
	return writeTool("save_evidence",
		"작업 디렉터리의 증거 파일을 작업 첨부로 등록합니다(스크린샷 / 데이터 샘플 / 로그 / HTML / JSON). 보고서와 함께 증거 패키지로 내보냅니다. 증거는 원본 그대로 보존하고 평문으로 유지합니다(마스킹/비식별화 없음, 제1자가 공식 검증을 위해 제출). 대용량 데이터셋은 전체를 등록할 수 있습니다(첨부 최대 300개/500MB). 같은 파일을 중복 등록하면 중복 제거됩니다.",
		obj(map[string]any{
			"path":       str("현재 실행 디렉터리 기준 경로(예: shots/login-userlist.png); ..를 사용해 작업 루트로 돌아갈 수 있음(예: ../miniapp/<appid>/source/app-service.js), 단 작업 디렉터리를 벗어날 수 없음"),
			"name":       str("선택 사항: 표시 이름(확장자 포함); 생략 시 파일명 사용"),
			"kind":       str("선택 사항: image|data|log|html|auto(기본값: 확장자로 추론)"),
			"source_url": str("선택 사항: 수집 출처 URL"),
			"note":       str("설명: 증명 대상(스크린샷이 보고서 캡션으로 사용되므로 반드시 구체적으로)"),
			"finding_id": map[string]any{"type": "integer", "description": "선택 사항: 이 증거가 어떤 취약점을 증명하는지(report_finding이 반환한 finding_id). 지정하면 해당 취약점 상세 페이지와 단일 취약점 보고서에 이 이미지가 표시됨"},
		}, "path"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path, Name, Kind, SourceURL, Note string
				FindingID                         int64 `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.artifactRecorder == nil {
				return actool.Errorf("증거 첨부 파일 저장소를 사용할 수 없습니다(현재 실행 환경에서 활성화되지 않음)"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("save_evidence에는 작업 컨텍스트가 필요합니다"), nil
			}
			if t.runDir == "" {
				return actool.Errorf("save_evidence에는 현재 실행 디렉터리가 필요합니다(내부에 주입되지 않음)"), nil
			}
			rec, err := t.artifactRecorder.RecordArtifact(t.taskID, a.FindingID, t.runDir, a.Path, a.Name, a.Kind, a.SourceURL, a.Note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, _ := json.Marshal(map[string]any{
				"artifact_id": rec.ID, "name": rec.Name, "kind": rec.Kind,
				"size_bytes": rec.SizeBytes, "note": rec.Note,
			})
			return actool.Text(fmt.Sprintf("evidence saved: artifact %d\n%s\n보고서 작성 시 ![설명](artifact:%d)을 사용하여 이 이미지를 인용할 수 있습니다.", rec.ID, out, rec.ID)), nil
		})
}

// listArtifacts는 이 작업에 등록된 증거 첨부 파일을 나열합니다(worker 확인 및 reporter 인용용).
// reporter에는 작업 컨텍스트가 없으므로 finding_id를 전달해 도구가 해당 작업을 역조회하게 할 수 있습니다(v0.4.20).
func (t *ToolSet) listArtifacts() actool.CoreTool {
	return readTool("list_artifacts",
		"이 작업에 등록된 증거 첨부 파일(id/이름/유형/크기/설명/출처)을 나열하고, 할당량(사용량/상한)을 함께 표시합니다. save_evidence가 한도에 도달한 후에는 반복해서 재시도하지 마십시오——할당량 상황을 운영자에게 알리고, 운영자가 작업 페이지에서 이전 첨부 파일을 삭제하거나 시스템 설정의 artifact_max_count를 높이도록 하십시오. 보고서를 작성할 때는 ![그림 설명](artifact:<id>)를 사용하여 이미지를 보고서에 삽입하십시오. reporter는 finding_id를 전달하여 해당 취약점이 속한 작업의 첨부 파일을 찾을 수 있습니다.",
		obj(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "선택: 현재 취약점 ID; reporter가 이를 사용해 소속 작업의 첨부 파일 목록을 찾음"},
		}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64 `json:"finding_id"`
			}
			_ = json.Unmarshal(in, &a)
			taskID := t.taskID
			if taskID <= 0 && a.FindingID > 0 && FindingTaskID != nil {
				if tid, err := FindingTaskID(a.FindingID); err == nil && tid != "" {
					if n, err := strconv.ParseInt(tid, 10, 64); err == nil {
						taskID = n
					}
				}
			}
			if ListTaskArtifacts == nil || taskID <= 0 {
				return actool.Text("[]"), nil
			}
			list, err := ListTaskArtifacts(fmt.Sprint(taskID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			payload := map[string]any{"artifacts": list}
			if TaskArtifactQuota != nil && taskID > 0 {
				qc, qb, qmc, qmb := TaskArtifactQuota(fmt.Sprint(taskID))
				payload["quota"] = map[string]any{"count": qc, "bytes": qb, "max_count": qmc, "max_bytes": qmb}
			}
			out, _ := json.Marshal(payload)
			return actool.Text(string(out)), nil
		})
}
