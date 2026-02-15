package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const usage = `Prism - HTTP/HTTPS proxy with per-user traffic logging

Usage:
  prism [options]           Start the proxy server
  prism hash-password       Generate a bcrypt hash for a new user password
  prism help                Show this help message

Options:
  -config string    Path to config file (if not set, uses environment variables)

Configuration:
  Prism can be configured via config file OR environment variables.
  If -config is provided, the config file is used. Otherwise, env vars are used.

Environment Variables:
  PRISM_ADDRESS        Listen address (default ":8080")
  PRISM_LOG_DIR        Log directory (default "/data/logs")
  PRISM_EXTRA_HEADERS  Comma-separated headers to log (e.g., "Accept-Language,Referer")
  PRISM_USERS          Users as "user1:hash1,user2:hash2" (required)

Config File (config.yaml):
  server:
    address: ":8080"
  logging:
    directory: "./logs"
    extra_headers:
      - "Accept-Language"
      - "Referer"
  users:
    alice:
      password_hash: "$2a$10$..."   # bcrypt hash from 'prism hash-password'

Quick Start (Config File):
  1. Generate password:  prism hash-password
  2. Add user to config.yaml with the hash
  3. Start proxy:        prism -config config.yaml

Quick Start (Docker):
  docker run -p 8080:8080 -e PRISM_USERS="alice:$HASH" -v ./logs:/data/logs prism

Log Output (JSON Lines per user):
  logs/alice.jsonl - {"timestamp":"...","method":"GET","host":"example.com",...}
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "hash-password":
			hashPassword()
			return
		case "help", "-help", "--help", "-h":
			fmt.Print(usage)
			return
		}
	}

	configPath := flag.String("config", "", "Path to config file")
	flag.Usage = func() { fmt.Print(usage) }
	flag.Parse()

	var cfg *Config
	var err error

	if *configPath != "" {
		cfg, err = LoadConfig(*configPath)
		if err != nil {
			log.Fatalf("Error loading config file: %v", err)
		}
		log.Printf("Loaded config from %s", *configPath)
	} else if HasEnvConfig() {
		cfg, err = LoadConfigFromEnv()
		if err != nil {
			log.Fatalf("Error loading config from environment: %v", err)
		}
		log.Println("Loaded config from environment variables")
	} else {
		fmt.Fprintln(os.Stderr, "Error: No configuration provided.")
		fmt.Fprintln(os.Stderr, "Use -config to specify a config file, or set PRISM_USERS environment variable.")
		fmt.Fprintln(os.Stderr, "Run 'prism help' for usage information.")
		os.Exit(1)
	}

	logger, err := NewUserLogger(cfg.Logging.Directory, cfg.Logging.ExtraHeaders)
	if err != nil {
		log.Fatalf("Error creating logger: %v", err)
	}
	defer logger.Close()

	auth := NewAuthenticator(cfg.Users)
	handler := NewProxyHandler(auth, logger)

	server := &http.Server{
		Addr:         cfg.Server.Address,
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	// Graceful shutdown
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("Starting proxy server on %s", cfg.Server.Address)
		log.Printf("Logging to %s", cfg.Logging.Directory)
		log.Printf("Configured users: %s", userList(cfg.Users))
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	<-done
	log.Println("Shutting down...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Printf("Error during shutdown: %v", err)
	}

	log.Println("Server stopped")
}

func hashPassword() {
	fmt.Print("Enter password: ")
	reader := bufio.NewReader(os.Stdin)
	password, err := reader.ReadString('\n')
	if err != nil {
		log.Fatalf("Error reading password: %v", err)
	}
	password = strings.TrimSpace(password)

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		log.Fatalf("Error hashing password: %v", err)
	}

	fmt.Printf("\nPassword hash:\n%s\n", hash)
}

func userList(users map[string]UserConfig) string {
	names := make([]string, 0, len(users))
	for name := range users {
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}
