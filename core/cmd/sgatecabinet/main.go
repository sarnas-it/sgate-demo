// Command sgatecabinet — SaaS-кабинет SGATE: принимает запуски и показывает их.
//
//	SGATE_CABINET_ADDR=:8090
//	SGATE_CABINET_DATA=./cabinet-data
//	CABINET_INGEST_TOKEN=<токен приёма запусков>
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"code.sarnas.ru/sgate/internal/cabinet"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", env("SGATE_CABINET_ADDR", ":8090"), "адрес прослушивания")
	data := flag.String("data", env("SGATE_CABINET_DATA", "./cabinet-data"), "каталог хранилища")
	token := flag.String("token", os.Getenv("CABINET_INGEST_TOKEN"), "токен приёма запусков")
	flag.Parse()

	store, err := cabinet.NewFileStore(*data)
	if err != nil {
		log.Fatalf("cabinet: %v", err)
	}
	srv, err := cabinet.NewServer(store, *token)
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
	log.Printf("cabinet: слушаю %s, данные %s", *addr, *data)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("cabinet: %v", err)
	}
}
