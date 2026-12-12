package llmpresets

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// models.dev의 api.json: 최상위 provider id → { models: { model id → entry } }.
// entry에서 우리가 관심 있는 것은 limit.context / limit.output / reasoning 세 필드뿐이며,
// 나머지(가격/모달리티/작성자)는 무시합니다.
type modelsDevFile struct {
	Providers map[string]struct {
		Models map[string]struct {
			Limit struct {
				Context int `json:"context"`
				Output  int `json:"output"`
			} `json:"limit"`
			Reasoning bool `json:"reasoning"`
		} `json:"models"`
	} `json:"providers"`
}

var fetchClient = &http.Client{Timeout: 60 * time.Second}

// fetchModelsDev는 전체 api.json(약 몇 MB)을 가져오며, 실패하면 error를 반환하고 호출자가 조용히 폴백함.
func fetchModelsDev() ([]byte, error) {
	resp, err := fetchClient.Get("https://models.dev/api.json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errHTTPStatus(resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

func parseModelsDev(body []byte) map[string]MetaEntry {
	var file modelsDevFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil
	}
	out := make(map[string]MetaEntry, 512)
	for _, prov := range file.Providers {
		for id, m := range prov.Models {
			if id == "" || m.Limit.Context <= 0 {
				continue
			}
			e := MetaEntry{
				ContextK:  m.Limit.Context / 1000,
				MaxOutput: m.Limit.Output / 1000,
				Reasoning: m.Reasoning,
			}
			if e.ContextK <= 0 {
				e.ContextK = 1 // 아주 작은 창(<1000)도 알려진 것으로 표시하여 미지의 것으로 처리되지 않게 합니다
			}
			lid := strings.ToLower(id)
			if _, exists := out[lid]; !exists || e.ContextK > out[lid].ContextK {
				out[lid] = e
			}
		}
	}
	return out
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string {
	return "models.dev가 HTTP를 반환했습니다 " + strconv.Itoa(e.code)
}

func errHTTPStatus(code int) error { return &httpStatusError{code: code} }
