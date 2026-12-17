package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"duoduo-terminal/internal/api"
	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/auth"
	"duoduo-terminal/internal/config"
	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/store"
	"duoduo-terminal/internal/tunnel"
)

const version = "1.0.0"

func main() {
	cfg := config.Load()

	listenFlag := flag.String("listen", cfg.ListenAddr, "HTTP listen address (e.g. :8088)")
	dataDirFlag := flag.String("data-dir", cfg.DataDir, "Data directory for SQLite DB and session recordings")
	guacdFlag := flag.String("guacd", cfg.GuacdAddr, "Guacamole guacd address for RDP (e.g. 127.0.0.1:4822)")
	flag.Parse()

	cfg.ListenAddr = *listenFlag
	if *dataDirFlag != cfg.DataDir {
		cfg.DataDir = *dataDirFlag
		_ = os.MkdirAll(cfg.DataDir, 0o750)
		cfg.DBPath = cfg.DataDir + "/duoduo.db"
		cfg.RecordDir = cfg.DataDir + "/recordings"
		_ = os.MkdirAll(cfg.RecordDir, 0o750)
	}
	cfg.GuacdAddr = *guacdFlag

	st, err := store.New(cfg.DBPath)
	if err != nil {
		log.Fatalf("failed to initialize database (%s): %v", cfg.DBPath, err)
	}
	defer func() { _ = st.Close() }()

	if err := st.EnsureAdmin(cfg.AdminUser, cfg.AdminPass); err != nil {
		log.Fatalf("failed to seed admin user: %v", err)
	}

	cipher := crypto.NewCipher(cfg.EncryptKey)
	authSvc := auth.NewService(cfg.JWTSecret, 24*time.Hour)
	hub := tunnel.NewGatewayHub(st)
	router := gateway.NewRouter(hub, cipher)
	sessions := audit.NewSessionManager()

	srv := api.NewServer(cfg, st, cipher, authSvc, hub, router, sessions)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		log.Printf("=======================================================")
		log.Printf("  Duoduo Terminal v%s", version)
		log.Printf("  Web UI & API : http://127.0.0.1%s", cfg.ListenAddr)
		log.Printf("  Database     : %s", cfg.DBPath)
		log.Printf("  Recordings   : %s", cfg.RecordDir)
		log.Printf("  Guacd (RDP)  : %s", cfg.GuacdAddr)
		log.Printf("  Default User : %s", cfg.AdminUser)
		log.Printf("=======================================================")
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("received signal %s, shutting down gracefully...", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
	log.Printf("duoduo-terminal stopped")
}
