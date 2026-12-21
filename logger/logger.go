// Package logger provides leveled console logging backed by the standard library log/slog package.
package logger

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
)

// LevelFatal represents an unrecoverable error level that exits the process after logging.
const LevelFatal = slog.LevelError + 4

var (
	levelVar = new(slog.LevelVar)
	handler  = &plainHandler{
		out:   os.Stdout,
		level: levelVar,
	}
	defaultLogger = slog.New(handler)
)

// plainHandler formats slog records as "LEVEL - HH:MM - message\n".
type plainHandler struct {
	mu    sync.Mutex
	out   io.Writer
	level *slog.LevelVar
}

func (h *plainHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *plainHandler) Handle(_ context.Context, r slog.Record) error {
	timestamp := r.Time.Format("15:04")
	level := formatLevel(r.Level)
	line := fmt.Sprintf("%s - %s - %s\n", level, timestamp, r.Message)

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.out, line)
	return err
}

func (h *plainHandler) WithAttrs(_ []slog.Attr) slog.Handler {
	return h
}

func (h *plainHandler) WithGroup(_ string) slog.Handler {
	return h
}

func formatLevel(level slog.Level) string {
	switch {
	case level >= LevelFatal:
		return "FATAL"
	case level >= slog.LevelError:
		return "ERROR"
	case level >= slog.LevelWarn:
		return "WARN"
	case level >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}

// SetOutput directs log output to w. Calling it with nil is a no-op.
func SetOutput(w io.Writer) {
	if w == nil {
		return
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	handler.out = w
}

// SetLevel updates the minimum log level emitted by the logger.
func SetLevel(level slog.Level) {
	levelVar.Set(level)
}

// Debug logs a message at DEBUG level.
func Debug(args ...any) {
	defaultLogger.Debug(fmt.Sprint(args...))
}

// Debugf logs a formatted message at DEBUG level.
func Debugf(format string, args ...any) {
	defaultLogger.Debug(fmt.Sprintf(format, args...))
}

// Info logs a message at INFO level.
func Info(args ...any) {
	defaultLogger.Info(fmt.Sprint(args...))
}

// Infof logs a formatted message at INFO level.
func Infof(format string, args ...any) {
	defaultLogger.Info(fmt.Sprintf(format, args...))
}

// Warn logs a message at WARN level.
func Warn(args ...any) {
	defaultLogger.Warn(fmt.Sprint(args...))
}

// Warnf logs a formatted message at WARN level.
func Warnf(format string, args ...any) {
	defaultLogger.Warn(fmt.Sprintf(format, args...))
}

// Error logs a message at ERROR level.
func Error(args ...any) {
	defaultLogger.Error(fmt.Sprint(args...))
}

// Errorf logs a formatted message at ERROR level.
func Errorf(format string, args ...any) {
	defaultLogger.Error(fmt.Sprintf(format, args...))
}

// Fatal logs a message at FATAL level and terminates the process with status code 1.
func Fatal(args ...any) {
	defaultLogger.Log(context.Background(), LevelFatal, fmt.Sprint(args...))
	os.Exit(1)
}

// Fatalf logs a formatted message at FATAL level and terminates the process with status code 1.
func Fatalf(format string, args ...any) {
	defaultLogger.Log(context.Background(), LevelFatal, fmt.Sprintf(format, args...))
	os.Exit(1)
}
