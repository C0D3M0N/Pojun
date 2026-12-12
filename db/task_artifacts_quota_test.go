package db

import (
	"context"
	"testing"
)

// #45/#50: 첨부 한도는 settings로 재정의할 수 있으며(기본 300/500MB), 삭제는 task_id 기준으로 정리합니다.
func TestArtifactQuotaSettingsOverride(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil || dsn == "" {
		t.Skip("no test database configured")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureTaskArtifactsTable(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_artifacts WHERE task_id IN ('quota-t1','quota-t2')`)
		_ = d.SetSetting(SettingArtifactMaxCount, "")
		_ = d.SetSetting(SettingArtifactMaxBytes, "")
	})

	// 1) 구성 없음 → 기본값
	c, b := d.ArtifactQuota()
	if c != ArtifactMaxTaskCountDefault || b != ArtifactMaxTaskBytesDefault {
		t.Fatalf("默认配额不符: count=%d bytes=%d", c, b)
	}

	// 2) settings 오버라이드가 적용됨
	_ = d.SetSetting(SettingArtifactMaxCount, "5000")
	_ = d.SetSetting(SettingArtifactMaxBytes, "1073741824")
	c, b = d.ArtifactQuota()
	if c != 5000 || b != 1073741824 {
		t.Fatalf("覆盖配额不符: count=%d bytes=%d", c, b)
	}

	// 3) 잘못된 값은 기본값으로 폴백(크래시 없음, 0으로 설정하지 않음)
	_ = d.SetSetting(SettingArtifactMaxCount, "-3")
	_ = d.SetSetting(SettingArtifactMaxBytes, "abc")
	c, b = d.ArtifactQuota()
	if c != ArtifactMaxTaskCountDefault || b != ArtifactMaxTaskBytesDefault {
		t.Fatalf("非法值应回落默认: count=%d bytes=%d", c, b)
	}
	_ = d.SetSetting(SettingArtifactMaxCount, "")
	_ = d.SetSetting(SettingArtifactMaxBytes, "")
}

func TestDeleteTaskArtifactScopedToTask(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil || dsn == "" {
		t.Skip("no test database configured")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureTaskArtifactsTable(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_artifacts WHERE task_id IN ('quota-t1','quota-t2')`)
	})
	a := &TaskArtifact{TaskID: "quota-t1", Name: "shot.png", Kind: "image", SizeBytes: 1234, Storage: "tasks/quota-t1/artifacts/shot.png"}
	if err := d.InsertTaskArtifact(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if a.ID == 0 {
		t.Fatal("插入后未回填 ID")
	}

	// 작업 간 삭제는 반드시 거부해야 합니다(#50: id 충돌로 인한 오삭제 방지)
	if _, _, err := d.DeleteTaskArtifact("quota-t2", a.ID); err == nil {
		t.Fatal("跨任务删除应失败")
	}
	// 정상 삭제 시 경로와 크기 반환
	path, size, err := d.DeleteTaskArtifact("quota-t1", a.ID)
	if err != nil || path != a.Storage || size != 1234 {
		t.Fatalf("删除返回异常: path=%s size=%d err=%v", path, size, err)
	}
	// 2차 삭제 404 의미(no rows)
	if _, _, err := d.DeleteTaskArtifact("quota-t1", a.ID); err == nil {
		t.Fatal("重复删除应报错")
	}
}
