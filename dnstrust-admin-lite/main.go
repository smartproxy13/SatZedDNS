package main

import (
	"bufio"
	"context"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dnstrust-admin-lite/internal/auth"
	"dnstrust-admin-lite/internal/config"
	"dnstrust-admin-lite/internal/web"
)

//go:embed web/static
var staticFiles embed.FS

func main() {
	configPath := flag.String("config", "/etc/dnstrust-admin/config.json", "path config JSON")
	flag.Parse()
	command := "serve"
	if flag.NArg() > 0 {
		command = flag.Arg(0)
	}

	switch command {
	case "hash-password":
		scanner := bufio.NewScanner(os.Stdin)
		if !scanner.Scan() {
			log.Fatal("password kosong")
		}
		hash, err := auth.HashPassword(strings.TrimSpace(scanner.Text()))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(hash)
	case "validate-config":
		cfg, err := config.Load(*configPath)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("config valid: listen=%s version=%s\n", cfg.Listen, cfg.Version)
	case "serve":
		run(*configPath)
	default:
		log.Fatalf("perintah tidak dikenal: %s", command)
	}
}

func run(configPath string) {
	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	assets, err := fs.Sub(staticFiles, "web/static")
	if err != nil {
		log.Fatalf("assets: %v", err)
	}
	server, err := web.New(cfg, configPath, assets)
	if err != nil {
		log.Fatalf("init web: %v", err)
	}
	server.StartCollector()
	// Instalasi lama belum meng-include ratelimit.conf; lengkapi sekali saat
	// start supaya setelan rate limit dari dashboard benar-benar dibaca unbound.
	server.EnsureUnboundIncludes()

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("dnstrust-admin-lite listen di %s (version %s)", cfg.Listen, cfg.Version)
		var err error
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			err = httpServer.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			err = httpServer.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
}
