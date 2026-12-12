package selfupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"
)

// smokeEnv는 스모크 테스트로 실행된 자식 프로세스가 Bootstrap을 바로 건너뛰게 합니다.
//
// 엄밀히 말하면 넣지 않아도 문제는 없다: 자식 프로세스의 os.Executable()은 pojun.new이고, 추론된
// 모든 경로에 .new 접두사가 붙어 실제 업그레이드 파일을 건드리지 않습니다. 하지만 이런 우연에 의존하기엔 너무 취약합니다,
// 명시적 단락은 한눈에 들어오고, 자식 프로세스의 쓸데없는 디스크 탐색도 한 번 줄입니다.
const smokeEnv = "POJUN_SELFUPDATE_SMOKE"

// Action은 Bootstrap이 main에 주는 명령입니다.
type Action int

const (
	// Continue: 평소대로 server를 시작합니다.
	Continue Action = iota
	// Restart: 즉시 ExitRestart로 종료하여 데몬 스크립트가 다시 띄우게 한다.
	Restart
)

// State는 이번 기동 시 업그레이드 상태를 기술하며, /api/update/check가 이를 프런트엔드에 그대로 전달
// "마지막 업그레이드가 성공했는지 아니면 롤백되었는지".
type State struct {
	Pending     bool   // 교체 후 안정성은 아직 확인되지 않았습니다.
	RolledBack  bool   // 이번 기동에서 방금 자동 롤백이 실행되었습니다
	FailedStage bool   // 스테이징 항목 검증/스모크 미통과로 폐기됨
	Detail      string // 사용자용 한 문장 설명
}

// Bootstrap는 main의 가장 앞에서 실행되며, 어떤 포트를 리슨하거나 데이터베이스를 열기 전에 호출해야 합니다.
//
// 세 가지 상황:
//
//	① 임시 파일 pojun.new 존재 → 검증 + 스모크, 통과 시 교체 설치 후 재시작 요구; 실패 시 폐기하고 구버전 계속 실행
//	② 마커 파일만 남음          → 방금 교체 설치를 마쳤다는 뜻이므로 시도 1회 누적; 연속 실패가 충분히 많으면 롤백
//	③ 아무것도 없음            → 정상 시작
func Bootstrap() (Action, State) {
	if os.Getenv(smokeEnv) != "" {
		return Continue, State{}
	}
	p, err := ResolvePaths()
	if err != nil {
		log.Printf("[update] 부트스트랩 건너뛰기: %v", err)
		return Continue, State{}
	}

	if _, err := os.Stat(p.New); err == nil {
		return applyStaged(p)
	}

	m, ok := readMarker(p.Marker)
	if !ok {
		return Continue, State{}
	}
	return confirmOrRollback(p, m)
}

// applyStaged 는 "임시 파일 존재" 상황을 처리합니다: 검증을 통과하면 교체하고, 실패하면 버립니다.
//
// 여기는 전체 업그레이드 체인에서 실행 파일을 덮어쓸 수 있는 유일한 곳이며, 마지막 관문입니다 — 스모크 테스트가 차단합니다
// 다운로드 손상, 아키텍처 선택 오류, 동적 링크 누락 같은 문제. 실행되지 않는 바이너리를 한 번 허용하면,
// 감시 스크립트가 지칠 줄 모르고 반복해서 이를 기동하면 Go 코드는 실행될 기회를 전혀 얻지 못하고 자동 롤백도 기대할 수 없습니다.
func applyStaged(p Paths) (Action, State) {
	m, _ := readMarker(p.Marker)

	if err := verifyStaged(p); err != nil {
		log.Printf("[update] 임시 저장한 새 버전이 검증을 통과하지 못해 폐기했으며, 현재 버전으로 계속 실행합니다: %v", err)
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		return Continue, State{FailedStage: true, Detail: "새 버전 검증 실패, 폐기됨:" + err.Error()}
	}

	if err := swap(p); err != nil {
		log.Printf("[update] 교체 실패, 현재 버전으로 계속 실행: %v", err)
		cleanStaged(p)
		_ = os.Remove(p.Marker)
		return Continue, State{FailedStage: true, Detail: "의상 변경 실패:" + err.Error()}
	}

	// 교체 성공. 마커를 보존해 다음 시작(새 버전이 실행됨)에서 안정 여부를 확인하게 합니다.
	m.Attempts = 0
	if m.StagedAt == 0 {
		m.StagedAt = time.Now().Unix()
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] 업그레이드 표시 기록 실패(자동 롤백 기능 상실): %v", err)
	}
	log.Printf("[update] %s(으)로 전환 완료, 재시작을 위해 종료(exit %d)", orUnknown(m.To), ExitRestart)
	return Restart, State{Pending: true}
}

// confirmOrRollback은 "교체 후 기동"을 처리: 시도 횟수를 누적하고, 초과하면 이전 버전으로 되돌린다.
//
// 카운트는 Go 코드가 실행된 뒤에만 증가하므로 "실행은 되지만 초기화 중 크래시"하는 경우를 다룹니다
// (설정 비호환, 포트 점유, DB 마이그레이션 실패) 같은 장애; "전혀 exec 불가"는 교체 전의
// 스모크 테스트가 막아야 하며, 둘을 합쳐야 완전합니다.
func confirmOrRollback(p Paths, m marker) (Action, State) {
	m.Attempts++
	if m.Attempts > maxAttempts {
		if err := rollback(p); err != nil {
			// 롤백도 모두 실패했으면 더 이상 재시작하지 마세요. 그렇지 않으면 무한 재시작에 빠집니다. 표시를 지우고,
			// 프로세스가 현재 상태대로 기동되도록 합니다 — 기동되지 않더라도 사용자는 최소한 로그에서 원인을 볼 수 있습니다.
			log.Printf("[update] 새 버전이 연속 %d회 시작에 실패했고 롤백도 실패했습니다: %v", maxAttempts, err)
			_ = os.Remove(p.Marker)
			return Continue, State{Detail: "새 버전 시작 실패 및 롤백 실패:" + err.Error()}
		}
		log.Printf("[update] 새 버전이 연속 %d회 시작에 실패해 %s로 롤백되었습니다. 재시작을 위해 종료합니다(exit %d)",
			maxAttempts, orUnknown(m.From), ExitRestart)
		_ = os.Remove(p.Marker)
		return Restart, State{RolledBack: true, Detail: fmt.Sprintf("새 버전 시작 실패로 %s(으)로 롤백되었습니다", orUnknown(m.From))}
	}
	if err := writeMarker(p.Marker, m); err != nil {
		log.Printf("[update] 업그레이드 플래그 업데이트 실패: %v", err)
	}
	log.Printf("[update] 새 버전 시작 중(%d/%d번째 시도), 안정적으로 실행되면 업그레이드 확인",
		m.Attempts, maxAttempts)
	return Continue, State{Pending: true}
}

// Settle은 새 버전이 안정적으로 실행 중임을 확인하고 업그레이드 표시를 지웁니다.
//
// main이 HTTP 리스너를 시작한 뒤 지연 호출합니다: 이 시간을 넘겨 살아 있어야 유효하고, 그렇지 않으면 표시는 그대로 둡니다,
// 다음 시작 시 롤백이 트리거될 때까지 시도 횟수를 계속 누적합니다.
func Settle() {
	p, err := ResolvePaths()
	if err != nil {
		return
	}
	settle(p)
}

func settle(p Paths) {
	if _, ok := readMarker(p.Marker); !ok {
		return // 업그레이드 후의 시작이 아니므로 할 일이 없습니다
	}
	if err := os.Remove(p.Marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[update] 업그레이드 마커 지우기 실패: %v", err)
		return
	}
	log.Printf("[update] 새 버전이 안정적으로 실행 중이며 업그레이드가 완료되었습니다(이전 버전은 %s로 보존됨)", p.Old)
}

// SettleDelay는 "새 버전이 살아남았다"고 판정하는 데 필요한 실행 시간입니다.
const SettleDelay = 30 * time.Second

// verifyStaged는 스테이징된 아티팩트를 검증합니다: 먼저 SHA256을 비교한 뒤 실제로 실행해 한 번 돌립니다.
func verifyStaged(p Paths) error {
	want, err := os.ReadFile(p.Sum)
	if err != nil {
		return fmt.Errorf("체크섬 읽기: %w", err)
	}
	got, err := fileSHA256(p.New)
	if err != nil {
		return fmt.Errorf("체크섬 계산: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(string(want)), got) {
		return errors.New("SHA256 불일치(다운로드 손상 또는 변조됨)")
	}
	return smokeTest(p.New)
}

// smokeTest는 -h로 새 바이너리를 실행해 현재 시스템에서 실제로 실행 가능한지 확인합니다.
// 이것은 다운로드 잘림, 아키텍처 선택 오류(exec format error), 의존성 누락 등 큰 범주의 문제를 막을 수 있습니다.
func smokeTest(bin string) error {
	return smokeTestWithArgs(bin, []string{"-h"})
}

// swap은 현재 바이너리를 스테이징된 새 버전으로 교체합니다.
//
// Unix와 Windows 모두 실행 중인 실행 파일의 rename을 허용합니다(Windows가 금지하는 것은 삭제와
// 덮어쓰기, rename은 해당 없음), 따라서 여기서는 플랫폼 구분이 필요 없고, 먼저 자신을 중지할 필요도 없다.
func swap(p Paths) error {
	// Windows의 rename은 기존 대상을 덮어쓰지 않으므로 이전 업그레이드가 남긴 .old를 먼저 지워야 합니다.
	if err := os.Remove(p.Old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("이전 백업 %s 정리: %w", p.Old, err)
	}
	if err := os.Rename(p.Current, p.Old); err != nil {
		return fmt.Errorf("현재 버전 백업: %w", err)
	}
	if err := os.Rename(p.New, p.Current); err != nil {
		// 교체에 실패했지만 현재 버전이 이미 옮겨졌으므로 반드시 원래대로 되돌려 놓아야 합니다. 그렇지 않으면 다음 시작 시 실행 파일이 없습니다.
		if rerr := os.Rename(p.Old, p.Current); rerr != nil {
			return fmt.Errorf("새 버전 적용 실패(%v), 현재 버전 복구도 실패: %w", err, rerr)
		}
		return fmt.Errorf("새 버전 탑재: %w", err)
	}
	_ = os.Remove(p.Sum)
	return nil
}

// rollback은 swap으로 백업한 이전 버전을 되돌립니다.
func rollback(p Paths) error {
	if _, err := os.Stat(p.Old); err != nil {
		return fmt.Errorf("롤백할 백업이 없습니다 %s: %w", p.Old, err)
	}
	// 시작되지 않는 새 버전은 바로 삭제하지 말고 .failed로 옮겨 조사용으로 남깁니다.
	failed := p.Current + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(p.Current, failed); err != nil {
		return fmt.Errorf("실패한 버전 이동: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		return fmt.Errorf("이전 버전 복원: %w", err)
	}
	return nil
}

// Rollback은 /api/update/rollback의 구현입니다: 이전 버전으로 능동적으로 되돌립니다.
// 교체만 수행하고, 재시작 역시 감시 스크립트에 맡깁니다(호출자는 이후 ExitRestart로 종료합니다).
func Rollback() error {
	p, err := ResolvePaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Old); err != nil {
		return errors.New("롤백할 이전 버전이 없습니다 (" + p.Old + " 존재하지 않음)")
	}
	cleanStaged(p)
	if err := smokeTest(p.Old); err != nil {
		return fmt.Errorf("이전 버전을 실행할 수 없어 롤백을 거부합니다: %w", err)
	}
	// 현재와 백업을 교환: 롤백 후에도 다시 되돌릴 수 있습니다.
	tmp := p.Current + ".swap"
	_ = os.Remove(tmp)
	if err := os.Rename(p.Current, tmp); err != nil {
		return fmt.Errorf("현재 버전 이동: %w", err)
	}
	if err := os.Rename(p.Old, p.Current); err != nil {
		_ = os.Rename(tmp, p.Current)
		return fmt.Errorf("이전 버전 로드: %w", err)
	}
	if err := os.Rename(tmp, p.Old); err != nil {
		log.Printf("[update] 롤백 후 백업 정리 실패(실행에 영향 없음): %v", err)
	}
	_ = os.Remove(p.Marker)
	return nil
}

// HasBackup은 롤백 가능한 이전 버전이 있는지 보고하며, 프런트엔드가 롤백 버튼을 표시할지 결정하는 데 사용됩니다.
func HasBackup() bool {
	p, err := ResolvePaths()
	if err != nil {
		return false
	}
	_, err = os.Stat(p.Old)
	return err == nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "알 수 없는 버전"
	}
	return s
}
