package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type LogEntry struct {
	Timestamp string            `json:"timestamp"`
	Method    string            `json:"method"`
	Host      string            `json:"host"`
	Path      string            `json:"path,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
}

type UserLogger struct {
	directory    string
	extraHeaders []string

	mu    sync.Mutex
	files map[string]*os.File
}

func NewUserLogger(directory string, extraHeaders []string) (*UserLogger, error) {
	if err := os.MkdirAll(directory, 0755); err != nil {
		return nil, fmt.Errorf("creating log directory: %w", err)
	}

	return &UserLogger{
		directory:    directory,
		extraHeaders: extraHeaders,
		files:        make(map[string]*os.File),
	}, nil
}

func (l *UserLogger) Log(username string, entry LogEntry) error {
	entry.Timestamp = time.Now().UTC().Format(time.RFC3339)

	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshaling log entry: %w", err)
	}
	data = append(data, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	file, err := l.getFile(username)
	if err != nil {
		return err
	}

	_, err = file.Write(data)
	return err
}

func (l *UserLogger) getFile(username string) (*os.File, error) {
	if f, ok := l.files[username]; ok {
		return f, nil
	}

	path := filepath.Join(l.directory, username+".jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("opening log file for %s: %w", username, err)
	}

	l.files[username] = f
	return f, nil
}

func (l *UserLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	var errs []error
	for _, f := range l.files {
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("closing log files: %v", errs)
	}
	return nil
}

func (l *UserLogger) ExtraHeaders() []string {
	return l.extraHeaders
}
