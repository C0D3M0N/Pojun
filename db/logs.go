package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// DBLog is one persisted backend log row from the server_logs table.
type DBLog struct {
	ID        int64
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

// InsertLog appends one log line and returns its auto-assigned id.
func (d *DB) InsertLog(level, tag, text string) (int64, error) {
	var id int64
	err := d.QueryRowContext(context.Background(),
		"INSERT INTO server_logs(level,tag,text) VALUES($1,$2,$3) RETURNING id",
		level, tag, text,
	).Scan(&id)
	return id, err
}

// RecentLogs returns the most recent limit rows, oldest-first.
func (d *DB) RecentLogs(limit int) ([]*DBLog, error) {
	rows, err := d.QueryContext(context.Background(),
		`SELECT id, created_at, level, tag, text
		   FROM server_logs
		  ORDER BY id DESC
		  LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBLog
	for rows.Next() {
		l := &DBLog{}
		if err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	// Reverse to oldest-first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// ListLogsBefore returns up to limit rows with id < beforeID, oldest-first.
func (d *DB) ListLogsBefore(beforeID int64, limit int) ([]*DBLog, error) {
	rows, err := d.QueryContext(context.Background(),
		`SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < $1
		  ORDER BY id DESC
		  LIMIT $2`, beforeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBLog
	for rows.Next() {
		l := &DBLog{}
		if err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	// Reverse to oldest-first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// LogLevelCount는 한 윈도 내 특정 level/tag의 로그 라인 수이다.
type LogLevelCount struct {
	Level string
	Tag   string
	Count int64
}

// LogCluster는 정규화 후 동일한 로그 그룹입니다(오류/panic 집계용).
type LogCluster struct {
	Level    string
	Tag      string
	Text     string
	Count    int64
	FirstAt  time.Time
	LastAt   time.Time
	SampleID int64
}

// LogLevelCounts는 since 이후 level/tag별 행 수를 반환한다(진단 패키지용).
func (d *DB) LogLevelCounts(since time.Time) ([]LogLevelCount, error) {
	rows, err := d.QueryContext(context.Background(),
		`SELECT level, tag, count(*) FROM server_logs
		  WHERE created_at >= $1 GROUP BY 1,2 ORDER BY 3 DESC LIMIT 200`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogLevelCount
	for rows.Next() {
		var c LogLevelCount
		if err := rows.Scan(&c.Level, &c.Tag, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LogErrorClusters는 since 이후 “앞 4KB 텍스트”로 집계한 오류 클러스터를 횟수 내림차순으로 반환합니다.
// left(text,4000)으로 집계하여, 동일 panic 스택의 주소/스레드 번호가 수천 개의 서로 다른 클러스터를 만드는 것을 피한다.
func (d *DB) LogErrorClusters(since time.Time, limit int) ([]LogCluster, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.QueryContext(context.Background(),
		`SELECT min(id), level, tag, left(text,4000) AS t, count(*), min(created_at), max(created_at)
		   FROM server_logs
		  WHERE created_at >= $1 AND level='error'
		  GROUP BY level, tag, t
		  ORDER BY count(*) DESC, max(created_at) DESC
		  LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogCluster
	for rows.Next() {
		var c LogCluster
		if err := rows.Scan(&c.SampleID, &c.Level, &c.Tag, &c.Text, &c.Count, &c.FirstAt, &c.LastAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LogSampleByLevel은 since 이후 지정된 level의 로그를 반환하며, tag별 각 그룹 최대 perTag개,
// warn/info용 계층 샘플링(한 유형의 과다 출력이 전체 로그를 밀어내지 않도록).
func (d *DB) LogSampleByLevel(since time.Time, level string, perTag int) ([]*DBLog, error) {
	if perTag <= 0 {
		perTag = 20
	}
	if level != "warn" && level != "info" {
		return nil, nil
	}
	rows, err := d.QueryContext(context.Background(),
		`SELECT id, created_at, level, tag, text FROM (
		   SELECT id, created_at, level, tag, text,
		          row_number() OVER (PARTITION BY tag ORDER BY id DESC) AS rn
		     FROM server_logs WHERE created_at >= $1 AND level=$2
		 ) x WHERE rn <= $3 ORDER BY id`, since, level, perTag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBLog
	for rows.Next() {
		l := &DBLog{}
		if err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneLogs는 만료/초과된 서버 로그를 정리합니다: 먼저 시간 범위로 삭제한 뒤, 행 수를 maxRows 이내로 줄입니다.
// 삭제된 행 수를 반환합니다. 진단 패키지에는 창 내 집계만 필요하며, 과거 로그는 다른 용도가 없습니다.
func (d *DB) PruneLogs(retain time.Duration, maxRows int64) error {
	ctx := context.Background()
	if retain > 0 {
		if _, err := d.ExecContext(ctx,
			`DELETE FROM server_logs WHERE created_at < now() - $1::interval`,
			fmt.Sprintf("%d hours", int(retain.Hours()))); err != nil {
			return err
		}
	}
	if maxRows > 0 {
		var cutoff int64
		err := d.QueryRowContext(ctx,
			`SELECT id FROM server_logs ORDER BY id DESC OFFSET $1 LIMIT 1`, maxRows).Scan(&cutoff)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if _, err := d.ExecContext(ctx, `DELETE FROM server_logs WHERE id <= $1`, cutoff); err != nil {
			return err
		}
	}
	return nil
}
