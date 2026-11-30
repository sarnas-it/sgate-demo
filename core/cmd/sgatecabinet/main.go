// Command sgatecabinet — SaaS-кабинет SGATE: принимает запуски и показывает их.
//
//	SGATE_CABINET_ADDR=:8090
//	SGATE_CABINET_DATA=./cabinet-data
//	CABINET_ADMIN_EMAIL / CABINET_ADMIN_PASSWORD — первый администратор
//	(нужны только при первом запуске, пароль мин. 12 символов)
package main

import (
	"flag"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"code.sarnas.ru/sgate/internal/cabinet"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envNum читает неотрицательное целое из окружения.
func envNum(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v >= 0 {
		return v
	}
	return def
}

func main() {
	// Логи — JSON-строками: их читает journald/сборщик, а не человек.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	addr := flag.String("addr", env("SGATE_CABINET_ADDR", ":8090"), "адрес прослушивания")
	data := flag.String("data", env("SGATE_CABINET_DATA", "./cabinet-data"), "каталог хранилища")
	adminEmail := flag.String("admin-email", os.Getenv("CABINET_ADMIN_EMAIL"), "email первого администратора")
	adminPass := flag.String("admin-password", os.Getenv("CABINET_ADMIN_PASSWORD"), "пароль первого администратора")
	base := flag.String("base", os.Getenv("SGATE_CABINET_BASE"), "базовый путь за прокси (например, /sgate)")
	flag.Parse()

	store, err := cabinet.NewFileStore(*data)
	if err != nil {
		log.Fatalf("cabinet: %v", err)
	}
	if _, err := store.BootstrapAdmin(*adminEmail, *adminPass); err != nil {
		log.Fatalf("cabinet: %v", err)
	}
	srv, err := cabinet.NewServer(store, *base)
	if err != nil {
		log.Fatalf("cabinet: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	// Политика хранения: старые запуски удаляются, чтобы данные не росли
	// бесконечно. Ноль отключает правило.
	retDays := envNum("SGATE_RETENTION_DAYS", 180)
	retRuns := envNum("SGATE_RETENTION_RUNS", 100)
	go srv.RetentionLoop(time.Duration(retDays)*24*time.Hour, retRuns, 24*time.Hour)

	log.Printf("cabinet: слушаю %s, данные %s", *addr, *data)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("cabinet: %v", err)
	}
}
