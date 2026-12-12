package vulnintel

import (
	"fmt"
	"strconv"
	"strings"
)

// semver 범위 판정: GHSA의 `vulnerable_version_range` 표현식을 대상 버전과 비교.
//
// ## 왜 라이브러리를 쓰지 않고 직접 작성하는가
//
// 1) 호스트 환경에 semver 도구 체인이 있다고 보장되지 않습니다(이것은 agent가 실행되는 최소 이미지입니다);
// 2) 표현식 형태는 실제로 매우 좁습니다: GHSA는 쉼표로 구분된 AND 조건만 사용하며, 각 조건은
//    `<op> <version>`(op ∈ {<, <=, >, >=, =}), **`||` 논리합 없음**,
//    **`^`/`~` 범위 축약은 없습니다**(실제 GitHub 데이터에서는 모두 명시적 경계입니다).
// 3) 잘못 판정할 때의 비용은 비대칭적입니다: **'영향 없음'으로 오판하면 모델이 취약점을 바로 건너뛰게 됩니다**—
//    바로 이 부분이 새로 공개된 CVE를 가장 쉽게 놓치는 지점입니다. 따라서 확실하지 않을 때는 항상 '영향 가능'으로 판정합니다.
//
// ## 보수적 전략
//
// - 대상 버전을 파싱할 수 없음(접미사가 붙은 프리릴리스, 사용자 지정 버전 번호) → **영향 없음** 판정은 틀림,
//   「영향받을 수 있음」으로 판단해야 합니다. 따라서 파싱 실패 → Affected=true, Reason에 「파싱 불가」를 명시합니다.
// - 구간 표현식에 알 수 없는 연산자가 있으면 → 마찬가지로 Affected=true(보수적).
// - 범위가 비어 있음(GHSA가 패키지는 제공했지만 범위는 제공하지 않음) → Affected=true + 'GHSA가 범위를 제공하지 않음'을 명확히 설명.

// semverRange는 이미 파싱된 버전 제약입니다.
type semverRange struct {
	// Op는 비교 연산자: < <= > >= =.
	Op string
	// Ver는 비교 대상 버전입니다.
	Ver semver
	// Raw는 원시 텍스트(오류 설명용)이다.
	Raw string
}

// semver는 비교 가능한 버전 번호입니다.
type semver struct {
	Major, Minor, Patch int
	// Pre는 사전 릴리스 식별자입니다(1.0.0-alpha → "alpha"). 비어 있음 = 정식 버전.
	Pre string
	// Valid가 false이면 파싱 실패를 의미합니다.
	Valid bool
	// Comparable가 false이면 '파싱은 되었지만 안정 버전과 크기를 비교해서는 안 됨'을 뜻합니다.
	//
	// 예: 8.3.1-dev-build, 1.0.0-SNAPSHOT, 2.0.0-patch1——이들은 **개발/빌드
	// 버전**, 버전 번호 자체가 불안정(다음 빌드도 8.3.1-dev-build일 수 있지만 내용은 다름).
	// 이것들을 GHSA의 「< 3.10.0」과 크기 비교하면 **거짓 결론**을 얻게 됩니다.
	//
	// 오판 방향은 비대칭적이다: 「영향 없음」으로 잘못 판단하면 모델이 취약점을 바로 건너뛰므로, 이런 경우
	// 일괄적으로 '영향받을 수 있음'으로 처리한다.
	Comparable bool
}

// parseSemver는 버전 번호를 파싱합니다.
//
// 지원: `1`, `1.2`, `1.2.3`, `1.2.3-alpha.1`, `v1.2.3`, `1.2.3-rc1`.
// 앞의 숫자 3개 세그먼트만 사용하고 뒤는 무시합니다(PHP의 8.3.1, .NET의 4.8.1이면 충분).
func parseSemver(s string) semver {
	v := semver{}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return v
	}
	// 프리릴리스: - 이후 부분을 추출합니다.
	pre := ""
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		pre = s[i+1:]
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	nums := make([]int, 0, 3)
	for _, p := range parts {
		if len(nums) >= 3 {
			break
		}
		// 세그먼트에는 숫자가 아닌 접미사(8.3.1RC1)가 있을 수 있습니다 — 숫자 접두사를 취합니다.
		digits := leadingDigits(p)
		if digits == "" {
			break
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			break
		}
		nums = append(nums, n)
	}
	if len(nums) == 0 {
		return v
	}
	v.Major = nums[0]
	if len(nums) > 1 {
		v.Minor = nums[1]
	}
	if len(nums) > 2 {
		v.Patch = nums[2]
	}
	v.Pre = pre
	v.Valid = true
	// 프리릴리스/개발 접미사 → 파싱은 되지만 비교 불가(semver.Comparable 설명 참고).
	v.Comparable = isComparablePre(pre)
	return v
}

// isComparablePre는 프리릴리스 식별자가 안정 버전과 크기 비교가 가능한지 판단합니다.
//
// 사양의 프리릴리스(alpha/beta/rc)는 **확정된 순서**가 있습니다(1.0.0-alpha < 1.0.0),
// 비교할 수 있음. 그러나 개발/빌드 식별자(dev, snapshot, build, rc1, patch1…)에는 이런 보장이 없음——
// 버전 번호가 불안정해서 비교 결론은 거짓이다.
func isComparablePre(pre string) bool {
	if pre == "" {
		return true
	}
	p := strings.ToLower(pre)
	for _, marker := range []string{"dev", "snapshot", "build", "nightly", "git", "dirty", "local", "patch"} {
		if strings.Contains(p, marker) {
			return false
		}
	}
	// 규격 사전 릴리스: alpha / beta / rc(숫자 접미사 포함 가능).
	normalized := strings.TrimRight(p, "0123456789")
	switch normalized {
	case "alpha", "beta", "rc", "pre", "preview":
		return true
	}
	// 인식할 수 없는 형태 → 비교 불가(보수적).
	return false
}

// leadingDigits는 문자열 앞부분의 연속된 숫자를 추출합니다.
func leadingDigits(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s[:i]
		}
	}
	return s
}

// compareSemver는 두 버전을 비교한다: -1 / 0 / 1.
//
// 프리릴리스 버전은 같은 번호의 정식 버전보다 **작습니다**(semver 규정: 1.0.0-alpha < 1.0.0).
func compareSemver(a, b semver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	switch {
	case a.Pre == "" && b.Pre == "":
		return 0
	case a.Pre == "":
		return 1 // 정식 버전 > 프리릴리스
	case b.Pre == "":
		return -1
	case a.Pre < b.Pre:
		return -1
	case a.Pre > b.Pre:
		return 1
	}
	return 0
}

// String은 버전을 문자열로 복원합니다(CPE 범위 컬럼에 기록하는 데 사용).
//
// 「0으로 채워 세 부분으로」 형식으로 복원합니다(1 → 1.0.0). VersionInRange의
// cmpVersions는 세그먼트별로 크기를 비교하며, 세그먼트 수가 달라도 결과에는 영향이 없지만 세 세그먼트를 모두 쓰면 표시하기 더 편합니다.
func (v semver) String() string {
	if !v.Valid {
		return ""
	}
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}

// ParseGhsaRange는 GHSA의 버전 범위 표현식을 파싱합니다.
//
// 지원 형태: 쉼표로 구분된 AND 조건, 각 항목은 `<op> <version>`.
// 파싱할 수 없는 항목은 건너뛰고 unknown에 기록됩니다. 호출자는 이에 따라 보수적 경로를 선택합니다.
func ParseGhsaRange(expr string) (conds []semverRange, unknown []string) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 1 {
			// 맨 버전 번호: 「= 해당 버전」으로 간주합니다.
			if v := parseSemver(fields[0]); v.Valid {
				conds = append(conds, semverRange{Op: "=", Ver: v, Raw: part})
				continue
			}
			unknown = append(unknown, part)
			continue
		}
		op := fields[0]
		switch op {
		case "<", "<=", ">", ">=", "=":
		default:
			unknown = append(unknown, part)
			continue
		}
		verStr := fields[1]
		// `<= 2.0`처럼 공백이 있는 것도 처리하고, `<=2.0`도 처리합니다(이미 Fields에서 분리됨).
		v := parseSemver(verStr)
		if !v.Valid {
			unknown = append(unknown, part)
			continue
		}
		if !v.Comparable {
			// 구간 끝점 자체가 개발 버전 → 이 조건은 판단할 수 없어 호출자가 보수적 경로를 타도록 넘깁니다.
			unknown = append(unknown, part)
			continue
		}
		conds = append(conds, semverRange{Op: op, Ver: v, Raw: part})
	}
	return conds, unknown
}

// GhsaVersionAffected는 대상 버전이 GHSA에서 제공한 영향 범위에 속하는지 판단합니다.
//
// 반환값:
//   - Affected=false: **확실히** 범위 내에 없음(범위 및 대상 버전 파싱 가능).
//   - Affected=true: 영향을 받을 수 있음——실제로 범위 안에 있거나 **확실하지 않음**
//     (버전 해석 불가, 구간에 알 수 없는 연산자 존재, 구간 비어 있음). 보수적 방향은 「오탐을 감수」.
//   - Reason: 사람/모델이 보는 판정 근거.
func GhsaVersionAffected(pkg GhsaPackage, targetVersion string) GhsaAffected {
	res := GhsaAffected{Package: pkg}
	target := parseSemver(targetVersion)
	if strings.TrimSpace(pkg.Range) == "" {
		res.Affected = true
		res.Reason = fmt.Sprintf("GHSA에 영향받는 버전 범위가 없음(패키지 %s) — 영향을 받을 수 있는 것으로 처리", pkg.Name)
		return res
	}
	conds, unknown := ParseGhsaRange(pkg.Range)
	if len(conds) == 0 {
		res.Affected = true
		res.Reason = fmt.Sprintf("GHSA 버전 범위 %q을(를) 해석할 수 없음(%s) — 영향을 받을 수 있는 것으로 처리", pkg.Range, strings.Join(unknown, "; "))
		return res
	}
	if !target.Valid {
		res.Affected = true
		res.Reason = fmt.Sprintf("대상 버전 %q을(를) 파싱할 수 없습니다. GHSA 범위는 %q입니다——영향을 받을 수 있는 것으로 처리합니다(수동으로 확인하세요)", targetVersion, pkg.Range)
		return res
	}
	if !target.Comparable {
		res.Affected = true
		res.Reason = fmt.Sprintf("대상 버전 %q은(는) 개발/프리릴리스 빌드입니다(버전 번호가 불안정하여 안정 버전 범위와 직접 크기를 비교할 수 없음),"+
			"GHSA 범위가 %q입니다——영향을 받을 수 있는 것으로 처리합니다(수동 확인 필요)", targetVersion, pkg.Range)
		return res
	}
	// 범위 내 모든 조건을 충족해야 함(AND).
	for _, c := range conds {
		cmp := compareSemver(target, c.Ver)
		ok := false
		switch c.Op {
		case "<":
			ok = cmp < 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case ">=":
			ok = cmp >= 0
		case "=":
			ok = cmp == 0
		}
		if !ok {
			res.Affected = false
			res.Reason = fmt.Sprintf("버전 %s이(가) %s을(를) 충족하지 않음(GHSA 범위 %q)", targetVersion, c.Raw, pkg.Range)
			return res
		}
	}
	res.Affected = true
	res.Reason = fmt.Sprintf("버전 %s이(가) GHSA 영향 범위 %q 내에 있습니다", targetVersion, pkg.Range)
	if len(unknown) > 0 {
		res.Reason += fmt.Sprintf("(구간에서 %s을(를) 인식하지 못하여 충족으로 처리됨)", strings.Join(unknown, "; "))
	}
	return res
}

// GhsaRangeUndetermined는 GHSA 항목의 버전 정보가 「미확인」인지 판단합니다.
//
// 두 가지 '미확인':
//  1. 패키지 정보가 전혀 없음(GHSA 항목에 affected가 없음)—패키지 수준 취약점이 아님(예: 저장소 수준 advisory);
//  2. 패키지는 있지만 범위가 비어 있음—GHSA 자체도 아직 범위를 정하지 못했습니다.
//
// NVD의 VersionRangeUndetermined와 동일한 사안의 두 출처입니다——**어느 한 출처라도 판별할 수 있으면
// **확정이라도.
func GhsaRangeUndetermined(f GhsaFinding) bool {
	if len(f.Packages) == 0 {
		return true
	}
	for _, p := range f.Packages {
		if strings.TrimSpace(p.Range) == "" {
			return true
		}
	}
	return false
}
