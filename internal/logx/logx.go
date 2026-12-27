// Package logx provides concurrent-safe dual-sink logging (colored terminal + ./logs/*.log).
package logx

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Options struct {
	LogDir    string
	Command   string
	Verbose   bool
	NoColor   bool
	DisableFS bool
}

type Logger struct {
	mu       sync.Mutex
	out      io.Writer
	errOut   io.Writer
	file     *os.File
	logPath  string
	verbose  bool
	color    bool
	secrets  []string
	sanitCmd string
}

var nonSlug = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func New(opts Options) (*Logger, error) {
	color := !opts.NoColor && os.Getenv("NO_COLOR") == "" && isTTY(os.Stdout)
	cmdSlug := nonSlug.ReplaceAllString(strings.TrimSpace(opts.Command), "_")
	if cmdSlug == "" {
		cmdSlug = "run"
	}

	l := &Logger{
		out:      os.Stdout,
		errOut:   os.Stderr,
		verbose:  opts.Verbose,
		color:    color,
		sanitCmd: cmdSlug,
	}

	if !opts.DisableFS {
		dir := opts.LogDir
		if dir == "" {
			dir = "logs"
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create log dir %s: %w", dir, err)
		}
		pattern := fmt.Sprintf("jioidu-%s-%s-*.log", time.Now().Format("20060102-150405"), cmdSlug)
		f, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, fmt.Errorf("create log file in %s: %w", dir, err)
		}
		if err := f.Chmod(0o600); err != nil {
			p := f.Name()
			_ = f.Close()
			_ = os.Remove(p)
			return nil, fmt.Errorf("chmod log file %s: %w", p, err)
		}
		l.file = f
		l.logPath = f.Name()
	}
	return l, nil
}

func Nop() *Logger {
	return &Logger{out: io.Discard, errOut: io.Discard}
}

func isTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

func (l *Logger) LogPath() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.logPath
}

func (l *Logger) RegisterSecret(secret string) {
	if l == nil || len(secret) < 2 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.secrets {
		if s == secret {
			return
		}
	}
	l.secrets = append(l.secrets, secret)
	sort.Slice(l.secrets, func(i, j int) bool {
		if len(l.secrets[i]) != len(l.secrets[j]) {
			return len(l.secrets[i]) > len(l.secrets[j])
		}
		return l.secrets[i] < l.secrets[j]
	})
}

func (l *Logger) scrub(msg string) string {
	for _, sec := range l.secrets {
		msg = strings.ReplaceAll(msg, sec, "[REDACTED]")
	}
	return msg
}

func (l *Logger) emit(level, code, prefix, format string, toErr bool, alwaysTerm bool, args ...any) {
	if l == nil {
		return
	}
	raw := fmt.Sprintf(format, args...)
	l.mu.Lock()
	defer l.mu.Unlock()

	clean := strings.TrimRight(l.scrub(raw), "\r\n")
	if l.file != nil {
		_, _ = fmt.Fprintf(l.file, "%s [%s] %s\n", time.Now().Format("2006-01-02T15:04:05.000Z07:00"), level, clean)
	}
	if !alwaysTerm && !l.verbose {
		return
	}
	dst := l.out
	if toErr {
		dst = l.errOut
	}
	if level == "STEP" {
		if l.color {
			_, _ = fmt.Fprintf(dst, "\n\033[%sm==> %s\033[0m\n", code, clean)
		} else {
			_, _ = fmt.Fprintf(dst, "\n==> %s\n", clean)
		}
		return
	}
	tag := prefix
	if l.color {
		tag = fmt.Sprintf("\033[%sm%s\033[0m", code, prefix)
	}
	_, _ = fmt.Fprintf(dst, "%s %s\n", tag, clean)
}

func (l *Logger) Step(format string, args ...any) { l.emit("STEP", "1;36", "==>", format, false, true, args...) }
func (l *Logger) Info(format string, args ...any) { l.emit("INFO", "1;34", "[*]", format, false, true, args...) }
func (l *Logger) OK(format string, args ...any)   { l.emit("OK", "1;32", "[+]", format, false, true, args...) }
func (l *Logger) Warn(format string, args ...any) { l.emit("WARN", "1;33", "[!]", format, false, true, args...) }
func (l *Logger) Error(format string, args ...any){ l.emit("ERR", "1;31", "[-]", format, true, true, args...) }
func (l *Logger) Debug(format string, args ...any){ l.emit("DBG", "0;90", "[~]", format, false, false, args...) }

// Meter tracks streaming byte transfers without cluttering file logs.
type Meter struct {
	log   *Logger
	label string
	total int64
	seen  int64
	start time.Time
	last  time.Time
}

func (l *Logger) NewMeter(label string, total int64) *Meter {
	return &Meter{log: l, label: label, total: total, start: time.Now()}
}

func (m *Meter) Write(p []byte) (int, error) {
	n := len(p)
	m.seen += int64(n)
	if m.log != nil && isTTY(os.Stdout) && time.Since(m.last) >= 250*time.Millisecond {
		m.last = time.Now()
		if m.total > 0 {
			pct := 100.0 * float64(m.seen) / float64(m.total)
			fmt.Fprintf(os.Stdout, "    %-22s %8s / %s (%.1f%%)\r", m.label, HumanBytes(m.seen), HumanBytes(m.total), pct)
		} else {
			fmt.Fprintf(os.Stdout, "    %-22s %8s\r", m.label, HumanBytes(m.seen))
		}
	}
	return n, nil
}

func (m *Meter) Done() {
	elapsed := time.Since(m.start)
	if isTTY(os.Stdout) {
		fmt.Fprint(os.Stdout, "\r"+strings.Repeat(" ", 64)+"\r")
	}
	rate := ""
	if secs := elapsed.Seconds(); secs > 0 {
		rate = fmt.Sprintf(" at %s/s", HumanBytes(int64(float64(m.seen)/secs)))
	}
	m.log.Debug("Transfer complete: %s (%s in %s%s)", m.label, HumanBytes(m.seen), elapsed.Round(time.Millisecond), rate)
}

func HumanBytes(n int64) string {
	val := float64(n)
	for _, unit := range []string{"B", "KiB", "MiB", "GiB"} {
		if val < 1024 || unit == "GiB" {
			if unit == "B" {
				return fmt.Sprintf("%.0f B", val)
			}
			return fmt.Sprintf("%.1f %s", val, unit)
		}
		val /= 1024
	}
	return fmt.Sprintf("%d B", n)
}
