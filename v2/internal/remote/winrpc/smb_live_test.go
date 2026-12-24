package winrpc

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"
)

// Живая проверка: SURVEYSCAN_SMB_HOST/PORT/USER/PASSWORD — Windows или Samba с ADMIN$ (без них — пропуск).
// Служб сценарий не создаёт.
func TestLiveSMB(t *testing.T) {
	host := os.Getenv("SURVEYSCAN_SMB_HOST")
	if host == "" {
		t.Skip("SURVEYSCAN_SMB_HOST не задан")
	}
	port, _ := strconv.Atoi(os.Getenv("SURVEYSCAN_SMB_PORT"))
	if port == 0 {
		port = 445
	}
	user, pw := os.Getenv("SURVEYSCAN_SMB_USER"), os.Getenv("SURVEYSCAN_SMB_PASSWORD")
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	if _, e := Connect(ctx, host, port, user, pw+"x"); !errors.Is(e, ErrAuth) {
		t.Fatalf("неверный пароль: %v", e)
	}
	w, e := Connect(ctx, host, port, user, pw)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	body := make([]byte, 5<<20)
	body[len(body)-1] = 7
	name := `Temp\surveyscan-live-test.bin`
	if e = w.Put(name, body); e != nil {
		t.Fatal(e)
	}
	got, e := w.Get(name)
	if e != nil || len(got) != len(body) || got[len(got)-1] != 7 {
		t.Fatal("файл прочитан не так, как записан", e)
	}
	if e = w.Remove(name); e != nil {
		t.Fatal(e)
	}
	if ok, e := w.Exists(name); ok || e != nil {
		t.Fatal("файл не удалён", e)
	}
	if ok, _, e := w.Service(ctx, "SurveyscanNoSuchService"); ok || e != nil {
		t.Fatal("несуществующая служба", ok, e)
	}
}
