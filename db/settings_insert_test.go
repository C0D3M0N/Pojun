package db

import (
	"fmt"
	"testing"
	"time"
)

// InsertSettingIfAbsent는 auth.password_hash의 폴백입니다: 호출자의 GetSetting 검사가
// DB 오류로 무효화될 수 있고, 동시 요청에 의해 선점될 수도 있습니다(bcrypt는 수십 밀리초 소요). 그래서 "최초 1회만
// "설정 가능"의 보장은 상위 if 판단이 아니라 기본 키 제약에 있어야 합니다.
func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	// 테스트 전용 key를 사용하고 개발 DB의 실제 auth.password_hash는 절대 건드리지 않습니다.
	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("首次写入应返回 inserted=true")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("键已存在时应返回 inserted=false")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("值被覆盖成 %q，应保持 %q", got, "first")
	}
}
