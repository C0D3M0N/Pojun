package db

// 지식 베이스 콘텐츠 팩(KB packs).
//
// 패키지 형식(파일만 읽고, 실행하지 않으며 외부 데이터의 압축을 풀지 않음):
//
//	skills/<skill>/kb-packs/<pack-id>/
//	  manifest.json   {id,name,version,schema,license,review_status,sources,entry_count,sha256}
//	  entries.jsonl    한 줄에 하나(entries.json 배열/단일 항목도 호환)
//
// 패키지는 skills 트리 안에 두고 기존 릴리스 패키지와 함께 배포되므로 Docker/설치 프로그램의 복사 목록을 수정할 필요가 없습니다.
// 시작 시 시딩은 id+version 기준으로 멱등입니다: 같은 버전은 한 번만 시딩하며, 버전 번호를 바꿔야 다시 스캔하지만, 같은 제목
// 항목은 kb_entries의 nkey 고유 키로 막혀 사용자 수정을 덮어쓰지 않습니다.
//
// 외부 임포트(pojun-maint library import)는 기본 draft이고, 명시적 --status approved만 승인됩니다.
// 그래야 기본 검색에 포함됩니다. 저장소와 함께 배포되는 skills 패키지는 manifest.review_status에 따라 시딩됩니다.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const kbPackManifestFile = "manifest.json"

// KBPackManifest는 콘텐츠 팩 메타데이터입니다. ReviewStatus는 팩과 함께 시드되는 항목의 초기 상태를 결정합니다:
// approved된 패키지는 수동 표본 검사를 마친 것으로 간주하며, 나머지는 모두 draft입니다. 지식 페이지에서 승인된 후에만 검색에 참여합니다.
type KBPackManifest struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Schema       int      `json:"schema"`
	License      string   `json:"license"`
	ReviewStatus string   `json:"review_status"`
	Sources      []string `json:"sources"`
	EntryCount   int      `json:"entry_count"`
	SHA256       string   `json:"sha256"`
}

// KBPack은 파싱 및 구조 검증이 완료된 콘텐츠 패키지입니다.
type KBPack struct {
	Dir      string
	Manifest KBPackManifest
	Entries  []KBEntryInput
}

// LoadKBPack은 콘텐츠 팩 하나를 읽고 구조 검증을 수행합니다. DB에 쓰지 않으며, lint/import와 시작 시 시딩에서 공용으로 사용됩니다.
func LoadKBPack(dir string) (*KBPack, error) {
	raw, err := os.ReadFile(filepath.Join(dir, kbPackManifestFile))
	if err != nil {
		return nil, fmt.Errorf("manifest 읽기: %w", err)
	}
	var m KBPackManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest 파싱: %w", err)
	}
	if m.Schema != 1 && m.Schema != 2 {
		return nil, fmt.Errorf("지원되지 않는 패키지 schema=%d(1/2만 지원)", m.Schema)
	}
	if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.Version) == "" {
		return nil, fmt.Errorf("manifest에 id/version 누락")
	}
	switch m.ReviewStatus {
	case "", "draft", "approved":
	default:
		return nil, fmt.Errorf("review_status=%q는 draft/approved만 가능합니다", m.ReviewStatus)
	}

	entriesPath := filepath.Join(dir, "entries.jsonl")
	data, err := os.ReadFile(entriesPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("entries.jsonl 읽기: %w", err)
		}
		entriesPath = filepath.Join(dir, "entries.json")
		data, err = os.ReadFile(entriesPath)
		if err != nil {
			return nil, fmt.Errorf("entries.jsonl/entries.json 읽기: %w", err)
		}
	}
	if m.SHA256 != "" {
		// Git autocrlf가 .jsonl을 CRLF로 변환할 수 있습니다. manifest에는 LF 내용 해시가 기록됩니다.
		// 검증 전에 줄바꿈을 통일해 Windows에서 새로 클론한 전체 패키지가 손상된 것으로 잘못 판정되지 않도록 합니다.
		hashData := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		sum := sha256.Sum256(hashData)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, strings.TrimSpace(m.SHA256)) {
			return nil, fmt.Errorf("entries 검증 실패: manifest=%s 실제=%s", m.SHA256, got)
		}
	}

	entries, err := decodeKBPackEntries(data, strings.HasSuffix(entriesPath, ".jsonl"))
	if err != nil {
		return nil, err
	}
	status := KBStatusDraft
	if m.ReviewStatus == "approved" {
		status = KBStatusApproved
	}
	for i := range entries {
		entries[i].Status = status
		if entries[i].Source == "" && len(m.Sources) == 1 {
			entries[i].Source = strings.TrimSpace(m.Sources[0])
		}
	}
	if m.EntryCount > 0 && len(entries) != m.EntryCount {
		return nil, fmt.Errorf("entry_count=%d, 실제 파싱 %d건", m.EntryCount, len(entries))
	}
	return &KBPack{Dir: dir, Manifest: m, Entries: entries}, nil
}

func decodeKBPackEntries(data []byte, jsonl bool) ([]KBEntryInput, error) {
	if !jsonl {
		// entries.json은 이전 시드와 같은 형식: 단일 객체 또는 배열.
		var one kbSeedEntry
		if err := json.Unmarshal(data, &one); err == nil && strings.TrimSpace(one.Title) != "" {
			return []KBEntryInput{kbSeedEntryToInput(one)}, nil
		}
		var many []kbSeedEntry
		if err := json.Unmarshal(data, &many); err != nil {
			return nil, fmt.Errorf("entries.json 파싱: %w", err)
		}
		out := make([]KBEntryInput, 0, len(many))
		for _, e := range many {
			if strings.TrimSpace(e.Title) == "" {
				continue
			}
			out = append(out, kbSeedEntryToInput(e))
		}
		return out, nil
	}

	out := []KBEntryInput{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 8<<20) // 단일 본문 상한 20k 문자, 8MB면 충분합니다.
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var e kbSeedEntry
		if err := json.Unmarshal([]byte(text), &e); err != nil {
			return nil, fmt.Errorf("entries.jsonl %d번째 줄: %w", line, err)
		}
		if strings.TrimSpace(e.Title) == "" {
			return nil, fmt.Errorf("entries.jsonl %d번째 줄에 title 누락", line)
		}
		out = append(out, kbSeedEntryToInput(e))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("entries.jsonl 읽기: %w", err)
	}
	return out, nil
}

// DiscoverKBPacks는 root 아래의 모든 <skill>/kb-packs/<id> 디렉터리(manifest.json 포함)를 반환한다.
// root가 없으면 빈 값을 반환한다(skills가 설치되지 않은 배포가 이 때문에 시작에 실패해서는 안 된다).
func DiscoverKBPacks(root string) ([]string, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, nil
	}
	pattern := filepath.Join(root, "*", "kb-packs", "*")
	dirs, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, kbPackManifestFile)); err != nil {
			continue
		}
		out = append(out, dir)
	}
	sort.Strings(out)
	return out, nil
}

// SeedKBPacks는 root 아래의 모든 콘텐츠 팩을 스캔하고 멱등적으로 시딩합니다. 개별 팩 실패는 다른 팩을 막지 않습니다;
// 호출자가 errs 기록을 담당합니다(server 시작 로그 / maint 출력).
func (d *DB) SeedKBPacks(root string) (seeded, skipped int, errs []error) {
	dirs, err := DiscoverKBPacks(root)
	if err != nil {
		return 0, 0, []error{err}
	}
	for _, dir := range dirs {
		p, err := LoadKBPack(dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", dir, err))
			continue
		}
		flag := kbPackFlag(p.Manifest.ID, p.Manifest.Version)
		if v, _, _ := d.GetSetting(flag); v == "done" {
			skipped++
			continue
		}
		if err := d.SeedKBPack(p); err != nil {
			errs = append(errs, fmt.Errorf("%s@%s: %w", p.Manifest.ID, p.Manifest.Version, err))
			continue
		}
		seeded++
	}
	return seeded, skipped, errs
}

// SeedKBPack은 id+version 기준으로 콘텐츠 팩을 멱등하게 시딩합니다.
func (d *DB) SeedKBPack(p *KBPack) error {
	if p == nil {
		return fmt.Errorf("빈 지식 팩")
	}
	return d.SeedKBEntriesBatch(kbPackFlag(p.Manifest.ID, p.Manifest.Version), p.Entries)
}

// kbPackFlag는 영숫자와 ._- 만 포함하는 setting key 생성.
func kbPackFlag(id, version string) string {
	return "kb_pack_" + safeFlagPart(id) + "_" + safeFlagPart(version)
}

func safeFlagPart(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "pack"
	}
	return out
}

// SetKBPackStatus는 팩 내 모든 항목의 초기 상태를 덮어씀(외부 가져오기 기본 draft용).
func SetKBPackStatus(p *KBPack, status string) error {
	if !ValidKBStatus(status) {
		return fmt.Errorf("%w: unknown status %q", ErrKBEntryInvalid, status)
	}
	for i := range p.Entries {
		p.Entries[i].Status = status
	}
	return nil
}

// ValidateKBPack은 내용 무결성 검사를 수행합니다(lint와 단위 테스트가 공유하며 DB에 연결하지 않음). 반환된 문제
// 모두 하드 오류로 간주: source 누락, 재현 가능한 명령 누락, 검증 방법 누락, 경계 설명 누락, 제목 중복,
// 단일 필드가 한도를 초과함. 파괴적 명령/키/공인 IP는 pojun-maint library lint가 추가로 스캔.
func ValidateKBPack(p *KBPack) []error {
	if p == nil {
		return []error{fmt.Errorf("빈 지식 팩")}
	}
	var errs []error
	m := p.Manifest
	if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.Version) == "" {
		errs = append(errs, fmt.Errorf("manifest에 id/version 누락"))
	}
	if strings.TrimSpace(m.Name) == "" {
		errs = append(errs, fmt.Errorf("manifest에 name이 없습니다"))
	}
	if strings.TrimSpace(m.License) == "" {
		errs = append(errs, fmt.Errorf("manifest에 license 누락(외부 출처는 라이선스/사용 방식을 반드시 명시)"))
	}
	if len(m.Sources) == 0 {
		errs = append(errs, fmt.Errorf("manifest sources가 비어 있음(원본 출처 URL/표준 번호를 반드시 나열해야 함)"))
	}
	if m.EntryCount > 0 && len(p.Entries) != m.EntryCount {
		errs = append(errs, fmt.Errorf("entry_count=%d, 실제 %d개", m.EntryCount, len(p.Entries)))
	}
	seen := map[string]string{}
	for i, e := range p.Entries {
		label := fmt.Sprintf("%d번째 《%s》", i+1, e.Title)
		key := kbNKey(e.Title)
		if key == "" {
			errs = append(errs, fmt.Errorf("%s에 title이 누락됨", label))
			continue
		}
		if prev, ok := seen[key]; ok {
			errs = append(errs, fmt.Errorf("%s이(가) 《%s》 제목과 중복됩니다", label, prev))
		} else {
			seen[key] = e.Title
		}
		if strings.TrimSpace(e.Source) == "" {
			errs = append(errs, fmt.Errorf("%s에 source가 없습니다(반드시 추적 가능해야 함)", label))
		}
		if strings.TrimSpace(e.Description) == "" && strings.TrimSpace(e.Detail) == "" {
			errs = append(errs, fmt.Errorf("%s description/detail이 모두 비어 있음", label))
		}
		if len(e.Commands) == 0 {
			errs = append(errs, fmt.Errorf("%s에 재현 가능한 명령이 없습니다", label))
		}
		if !kbHasVerification(e) {
			errs = append(errs, fmt.Errorf("%s에 검증 방법이 없습니다(detail에 '검증' 또는 verification 필드가 포함되어야 함)", label))
		}
		if !kbHasBoundary(e) {
			errs = append(errs, fmt.Errorf("%s에 경계/오탐 설명이 누락되었습니다(detail에 「오탐/경계/전제/적용/제한」 포함 필요)", label))
		}
		if err := ValidateKBEntryInput(e); err != nil {
			errs = append(errs, fmt.Errorf("%s %v", label, err))
		}
	}
	return errs
}

func kbHasVerification(e KBEntryInput) bool {
	return strings.Contains(e.Detail, "검증") || strings.Contains(e.Detail, "재현")
}

func kbHasBoundary(e KBEntryInput) bool {
	for _, k := range []string{"오탐", "경계", "전치", "적용", "제한", "해당 없음"} {
		if strings.Contains(e.Detail, k) {
			return true
		}
	}
	return false
}

// ValidateKBEntryInput은 lint/import에 노출되는 항목 검증입니다(Create의 정규화 규칙 재사용).
func ValidateKBEntryInput(in KBEntryInput) error {
	_, _, err := normalizeKBEntryInput(in)
	return err
}
