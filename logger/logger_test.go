package logger

import (
	"bytes"
	"log/slog"
	"os"
	"regexp"
	"testing"
)

var linePattern = regexp.MustCompile(`^(DEBUG|INFO|WARN|ERROR|FATAL) - \d{2}:\d{2} - .+\n$`)

func TestLoggerFormatAndLevels(t *testing.T) {
	var buf bytes.Buffer
	SetOutput(&buf)
	t.Cleanup(func() {
		SetOutput(os.Stdout)
		SetLevel(slog.LevelInfo)
	})

	SetLevel(slog.LevelInfo)
	Debug("should be hidden")
	if buf.Len() != 0 {
		t.Fatalf("expected debug message to be filtered, got %q", buf.String())
	}

	Info("server started")
	got := buf.String()
	if !linePattern.MatchString(got) {
		t.Fatalf("unexpected log format: %q", got)
	}
	if !bytes.Contains(buf.Bytes(), []byte("INFO - ")) || !bytes.Contains(buf.Bytes(), []byte("server started")) {
		t.Fatalf("unexpected log content: %q", got)
	}

	buf.Reset()
	Infof("port %d", 443)
	if !bytes.Contains(buf.Bytes(), []byte("INFO - ")) || !bytes.Contains(buf.Bytes(), []byte("port 443")) {
		t.Fatalf("unexpected Infof content: %q", buf.String())
	}

	buf.Reset()
	Warn("warning text")
	if !bytes.Contains(buf.Bytes(), []byte("WARN - ")) || !bytes.Contains(buf.Bytes(), []byte("warning text")) {
		t.Fatalf("unexpected Warn content: %q", buf.String())
	}

	buf.Reset()
	Error("error text")
	if !bytes.Contains(buf.Bytes(), []byte("ERROR - ")) || !bytes.Contains(buf.Bytes(), []byte("error text")) {
		t.Fatalf("unexpected Error content: %q", buf.String())
	}

	buf.Reset()
	SetLevel(slog.LevelDebug)
	Debug("now visible")
	if !bytes.Contains(buf.Bytes(), []byte("DEBUG - ")) || !bytes.Contains(buf.Bytes(), []byte("now visible")) {
		t.Fatalf("expected debug message to be logged, got %q", buf.String())
	}
}
