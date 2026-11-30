package cabinet

import (
	"testing"
	"time"
)

// Векторы RFC 6238 (SHA-1, секрет «12345678901234567890»), 6 младших цифр
// из 8-значных эталонов.
func TestTOTPCode(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, c := range cases {
		got, err := totpCode(secret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("t=%d: код %s, ожидался %s", c.unix, got, c.want)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	secret := GenerateTOTPSecret()
	now := time.Now()
	code, err := totpCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(secret, code, now) {
		t.Error("текущий код не принят")
	}
	if !VerifyTOTP(secret, code, now.Add(30*time.Second)) {
		t.Error("соседний шаг не принят")
	}
	if VerifyTOTP(secret, code, now.Add(5*time.Minute)) {
		t.Error("код из другого окна принят")
	}
	if VerifyTOTP(secret, "000000", now) && code != "000000" {
		t.Error("мусорный код принят")
	}
}
