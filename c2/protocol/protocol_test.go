package protocol

import (
	"bytes"
	"testing"
	"time"
)

func TestSessionKeyDeterministicAndBound(t *testing.T) {
	secret := []byte("bootstrap-secret-32-bytes-long!!!")
	k1, err := DeriveSessionKey(secret, "lt", "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := DeriveSessionKey(secret, "lt", "sess-1")
	if !bytes.Equal(k1, k2) {
		t.Fatal("same inputs must derive the same key")
	}
	k3, _ := DeriveSessionKey(secret, "lt", "sess-2")
	if bytes.Equal(k1, k3) {
		t.Fatal("different session must derive a different key")
	}
	if len(k1) != SessionKeyLen {
		t.Fatalf("key length %d", len(k1))
	}
}

func TestSealOpenAndTamper(t *testing.T) {
	key, _ := DeriveSessionKey([]byte("secret"), "lt", "s1")
	enc, err := Seal(key, []byte(`{"ts":1,"seq":1}`))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Open(key, enc)
	if err != nil || string(pt) != `{"ts":1,"seq":1}` {
		t.Fatalf("open: %v %q", err, pt)
	}
	// 암호문을 변조하면 반드시 실패해야 하며, 부분 평문도 반환해서는 안 됩니다.
	raw := []byte(enc)
	raw[len(raw)/2] ^= 0xff
	if _, err := Open(key, string(raw)); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	other, _ := DeriveSessionKey([]byte("secret"), "lt", "s2")
	if _, err := Open(other, enc); err == nil {
		t.Fatal("wrong session key must fail")
	}
}

func TestSignVerify(t *testing.T) {
	body := []byte(`{"payload_token":"abc","ts":123}`)
	sig := Sign([]byte("sec"), body)
	if !VerifySign([]byte("sec"), body, sig) {
		t.Fatal("valid signature rejected")
	}
	if VerifySign([]byte("sec"), append(body, 'x'), sig) {
		t.Fatal("signature must bind the exact body")
	}
	if VerifySign([]byte("other"), body, sig) {
		t.Fatal("wrong secret accepted")
	}
}

func TestClockAndReplay(t *testing.T) {
	if err := CheckTS(time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := CheckTS(time.Now().Add(-10 * time.Minute).Unix()); err == nil {
		t.Fatal("old timestamp accepted")
	}
	g := NewReplayGuard()
	ts := time.Now().Unix()
	if err := g.UseNonce("n1", ts); err != nil {
		t.Fatal(err)
	}
	if err := g.UseNonce("n1", ts); err != ErrReplay {
		t.Fatalf("nonce replay: %v", err)
	}
	if err := g.NextSeq("s", 2); err != nil {
		t.Fatal(err)
	}
	if err := g.NextSeq("s", 2); err != ErrReplay {
		t.Fatalf("seq replay: %v", err)
	}
	if err := g.NextSeq("s", 3); err != nil {
		t.Fatal(err)
	}
}

// 세션 키가 폐기된 후에는 재생 커서도 회수할 수 있어야 합니다; 그렇지 않으면 seqs가 등록 횟수에 따라 무한히 증가합니다.
func TestForgetSessionDropsSequenceCursor(t *testing.T) {
	g := NewReplayGuard()
	if err := g.NextSeq("sid-1", 5); err != nil {
		t.Fatal(err)
	}
	g.ForgetSession("sid-1")
	if err := g.NextSeq("sid-1", 1); err != nil {
		t.Fatalf("after ForgetSession a new session must start from seq 1: %v", err)
	}
	g.ForgetSession("missing")
}
