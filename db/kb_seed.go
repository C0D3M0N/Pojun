package db

// 내장/지식 팩 항목 시딩 및 로딩.
//
// 시드 본문은 skills/<skill>/kb-packs/<id>/{manifest.json,entries.jsonl}에 둡니다,
// 스킬 디렉터리와 함께 배포되어 수동 검토 및 버전 관리가 용이합니다. 시작 시 server가 읽은 뒤 호출합니다
// SeedKBPacks 멱등 시딩: settings flag에 id+version을 기록하고, 이미 삽입했으면 건너뛰며; 사용자의 이후
// 수정/삭제는 되살아나지 않는다.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// kbSeedEntry는 시드/지식 패키지 JSON의 구조입니다. KBEntryInput과의 차이는 포함하지 않는다는 점입니다
// 런타임 필드(task_id / created_by)이며, layer/confidence/source는 생략할 수 있습니다.
// Verification/Boundary는 선택적 명시 필드입니다. 생략 시 detail의 "검증/오탐"에 의해
// 하위 섹션으로 수용(lint가 적어도 한 가지 형식이 존재하는지 검사).
type kbSeedEntry struct {
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Detail       string   `json:"detail"`
	Commands     []string `json:"commands"`
	Tags         []string `json:"tags"`
	Layer        string   `json:"layer"`
	Confidence   string   `json:"confidence"`
	Source       string   `json:"source"`
	Products     []string `json:"products"`
	VulnClasses  []string `json:"vuln_classes"`
	Platforms    []string `json:"platforms"`
	CVEIDs       []string `json:"cve_ids"`
	License      string   `json:"license"`
	Verification string   `json:"verification,omitempty"`
	Boundary     string   `json:"boundary,omitempty"`
}

// LoadKBSeeds는 시드 디렉터리(*.json, 파일당 하나의 항목 또는 배열) 또는 단일 파일을 읽습니다.
func LoadKBSeeds(path string) ([]KBEntryInput, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	var files []string
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			files = append(files, filepath.Join(path, e.Name()))
		}
		sort.Strings(files)
	} else {
		files = []string{path}
	}

	out := []KBEntryInput{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f, err)
		}
		// 파일 하나는 단일 객체일 수도 있고 배열일 수도 있습니다.
		var one kbSeedEntry
		if err := json.Unmarshal(raw, &one); err == nil && one.Title != "" {
			out = append(out, kbSeedEntryToInput(one))
			continue
		}
		var many []kbSeedEntry
		if err := json.Unmarshal(raw, &many); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		for _, e := range many {
			if e.Title == "" {
				continue
			}
			out = append(out, kbSeedEntryToInput(e))
		}
	}
	return out, nil
}

func kbSeedEntryToInput(e kbSeedEntry) KBEntryInput {
	layer := e.Layer
	if layer == "" {
		layer = KBLayerGeneral
	}
	conf := e.Confidence
	if conf == "" {
		conf = KBConfidenceObserved
	}
	detail := strings.TrimSpace(e.Detail)
	if v := strings.TrimSpace(e.Verification); v != "" && !strings.Contains(detail, v) {
		detail += "\n\n검증:" + v
	}
	if b := strings.TrimSpace(e.Boundary); b != "" && !strings.Contains(detail, b) {
		detail += "\n\n경계/오탐:" + b
	}
	return KBEntryInput{
		Title:       e.Title,
		Description: e.Description,
		Detail:      detail,
		Commands:    e.Commands,
		Tags:        e.Tags,
		Layer:       layer,
		Origin:      KBOriginSeed,
		Status:      KBStatusApproved, // 시드는 수작업으로 정리되어 바로 사용 가능합니다
		Confidence:  conf,
		Source:      e.Source,
		CreatedBy:   "system",
		Products:    e.Products,
		VulnClasses: e.VulnClasses,
		Platforms:   e.Platforms,
		CVEIDs:      e.CVEIDs,
		License:     e.License,
	}
}

// SeedKBEntriesBatch는 호출자가 지정한 setting flag로 항목 배치를 멱등하게 시딩합니다.
// 콘텐츠 팩(kb_pack_<id>_<version>)은 수동 가져오기와 공유; flag가 이미 done이면 전체 배치를 건너뜀,
// 동일 버전은 한 번만 재생되고, 사용자가 삭제한 항목은 되살리지 않도록 보장한다.
func (d *DB) SeedKBEntriesBatch(flag string, entries []KBEntryInput) error {
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if len(entries) == 0 {
		// 시드가 없으면 우선 배치 마크를 남겨 매번 시작할 때 중복 스캔을 피한다.
		return d.SetSetting(flag, "done")
	}
	s := d.KB()
	for _, in := range entries {
		if in.Origin == "" {
			in.Origin = KBOriginSeed
		}
		if in.Status == "" {
			in.Status = KBStatusApproved
		}
		if _, err := s.Create(in); err != nil {
			if err == ErrKBEntryNameConflict {
				continue
			}
			return fmt.Errorf("kb seed %q: %w", in.Title, err)
		}
	}
	return d.SetSetting(flag, "done")
}
