package notify

// Snapshot은 notification_events.snapshot JSONB 컬럼의 계약입니다. 기록하는 쪽은 db 계층의
// 취약점 저장 트랜잭션으로, 읽는 쪽은 server 계층의 전달 엔진과 필터 매칭입니다. 정의를 이 패키지에 둔 이유는 이것이
// 「알림 도메인」의 페이로드: db는 직렬화만 담당하고 필드 의미는 이해하지 않습니다.
//
// 왜 취약점 필드를 중복 저장하고 렌더링 시 다시 조회하지 않는가: 취약점은 나중에 이름, 등급, 상태가 변경될 수 있고,
// 푸시 내용은 **사건 당시**의 결론을 반영해야 함—재조회하면 '나중에 low로 변경된' 결과가 나옴.
// 위험한 오해입니다. 또한 이 때문에 fan-out과 렌더링은 findings/tasks/assets 세 테이블을 JOIN할 필요가 없습니다.
type Snapshot struct {
	// 이벤트 유형: finding_created / finding_status_changed
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// kind=finding_status_changed일 때만 비어 있지 않습니다.
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
}

// Item은 푸시 대기 중인 취약점 한 건으로, 채널 렌더링에 사용됩니다.
type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets 는 파싱된 자산 표시 이름(예: 도메인/IP)입니다. server 계층에서 채웁니다——
	// 이 패키지는 DB를 건드리지 않아 이름을 가져올 수 없습니다.
	Assets []string
	// DetailURL은 취약점 상세 역링크이며, 비어 있으면 public_base_url이 설정되지 않은 것이므로 렌더링 시 생략합니다.
	DetailURL string
	// 상태 변경 이벤트 전용; 두 항목이 모두 비어 있지 않으면 '처리 대기 → 수정 완료'로 렌더링합니다.
	FromStatus string
	ToStatus   string
}

// IsStatusChange는 해당 항목이 상태 변경 이벤트인지 보고합니다.
func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title은 항목의 표시 제목을 반환합니다: 수동 명명된 name을 우선하고, 없으면 취약점 유형 vulnclass로 폴백,
// 둘 다 비어 있으면 자리 표시자를 사용하세요 — 절대 빈 제목을 출력하지 않습니다.
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(이름 없는 취약점)"
}

// Message는 한 번의 채널 전송의 전체 내용입니다.
type Message struct {
	// 단일 푸시 시 길이는 1; 요약 푸시(digest) 시에는 한 배치 전체입니다.
	// 빈 슬라이스는 허용되지 않으며, 호출자는 최소 한 개를 보장해야 합니다.
	Items []Item
	// Batch=true일 때는 요약 메시지로 렌더링합니다(제목을 바꾸고, 시간 범위와 건수를 포함).
	Batch bool
	// WindowMinutes는 집계 주기(분)이며, Batch=true일 때만 '최근 N분' 문구에 사용됩니다.
	// 렌더링 시 time.Since를 계산하지 않고 의도적으로 설정에서 명시적으로 전달합니다: 렌더링이 결정적이어야 테스트하기 쉽습니다.
	WindowMinutes int
	// HomeURL은 플랫폼 패널 주소입니다(전역 public_base_url); 비어 있으면 패널 진입점을 포함하지 않습니다.
	HomeURL string
}
