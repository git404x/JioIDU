// Package sysx encapsulates subprocess execution, hardened SSH/SCP transport,
// network interface telemetry, and typed goroutine fan-out.
package sysx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"jioidu/internal/logx"
)

type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

func RequireTools(tools ...string) error {
	var missing []string
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required tool(s) in PATH: %s", strings.Join(missing, ", "))
	}
	return nil
}

func RunCmd(ctx context.Context, log *logx.Logger, name string, args ...string) (CmdResult, error) {
	return RunCmdEnv(ctx, log, nil, name, args...)
}

func RunCmdEnv(ctx context.Context, log *logx.Logger, extraEnv map[string]string, name string, args ...string) (CmdResult, error) {
	start := time.Now()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = os.Environ()
		for k, v := range extraEnv {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	if log != nil {
		log.Debug("exec (%s, rc=%d): %s %s", time.Since(start).Round(time.Millisecond), code, name, strings.Join(args, " "))
		if s := strings.TrimSpace(stderr.String()); s != "" {
			log.Debug("stderr: %s", s)
		}
	}
	return CmdResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: code}, err
}

// Parallel executes work concurrently across items preserving result ordering.
func Parallel[T any, R any](ctx context.Context, items []T, fn func(context.Context, T) (R, error)) ([]R, error) {
	out := make([]R, len(items))
	errs := make([]error, len(items))
	var wg sync.WaitGroup
	for idx, item := range items {
		wg.Add(1)
		go func(i int, val T) {
			defer wg.Done()
			out[i], errs[i] = fn(ctx, val)
		}(idx, item)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

type SSHClient struct {
	Host       string
	User       string
	KeyPath    string
	Password   *string // nil => key auth; "" => Dropbear none auth; non-empty => SSH_ASKPASS
	KnownHosts string
	Timeout    time.Duration
	Log        *logx.Logger
}

func (s *SSHClient) opts(isSCP bool) []string {
	user := s.User
	if user == "" {
		user = "root"
	}
	_ = user
	kh := s.KnownHosts
	strict := "no"
	if kh == "" {
		kh = os.DevNull
	} else {
		strict = "accept-new"
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	opts := []string{
		"-o", "StrictHostKeyChecking=" + strict,
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "LogLevel=ERROR",
		"-o", fmt.Sprintf("ConnectTimeout=%d", int(timeout.Seconds())),
	}
	if !isSCP {
		opts = append([]string{"-n"}, opts...)
	}
	switch {
	case s.Password == nil && s.KeyPath != "":
		opts = append(opts, "-i", s.KeyPath, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes")
	case s.Password != nil && *s.Password == "":
		opts = append(opts, "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=none", "-o", "BatchMode=yes")
	case s.Password != nil:
		opts = append(opts, "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-o", "PreferredAuthentications=password")
	}
	return opts
}

func (s *SSHClient) target() string {
	user := s.User
	if user == "" {
		user = "root"
	}
	return user + "@" + s.Host
}

func (s *SSHClient) withAskpass(fn func(env map[string]string) error) error {
	if s.Password == nil || *s.Password == "" {
		return fn(nil)
	}
	if s.Log != nil {
		s.Log.RegisterSecret(*s.Password)
	}
	f, err := os.CreateTemp("", "jioidu-askpass-*")
	if err != nil {
		return err
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.WriteString("#!/bin/sh\nprintf '%s\\n' \"$JIOIDU_SSH_PW\"\n"); err != nil {
		f.Close()
		return err
	}
	_ = f.Chmod(0o700)
	_ = f.Close()
	return fn(map[string]string{
		"SSH_ASKPASS":         path,
		"SSH_ASKPASS_REQUIRE": "force",
		"DISPLAY":             ":0",
		"JIOIDU_SSH_PW":       *s.Password,
	})
}

func (s *SSHClient) Run(ctx context.Context, remoteCmd string) (string, error) {
	if err := RequireTools("ssh"); err != nil {
		return "", err
	}
	args := append(s.opts(false), s.target(), remoteCmd)
	var res CmdResult
	err := s.withAskpass(func(env map[string]string) error {
		var runErr error
		res, runErr = RunCmdEnv(ctx, s.Log, env, "ssh", args...)
		return runErr
	})
	if err != nil {
		return res.Stdout, fmt.Errorf("ssh failed (rc=%d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}

// RunAllowReboot tolerates exit codes 255 and 246 emitted when reboot/sysupgrade disconnects SSH.
func (s *SSHClient) RunAllowReboot(ctx context.Context, remoteCmd string) error {
	if err := RequireTools("ssh"); err != nil {
		return err
	}
	args := append(s.opts(false), s.target(), remoteCmd)
	var res CmdResult
	err := s.withAskpass(func(env map[string]string) error {
		var runErr error
		res, runErr = RunCmdEnv(ctx, s.Log, env, "ssh", args...)
		if runErr != nil && (res.ExitCode == 255 || res.ExitCode == 246) {
			return nil
		}
		return runErr
	})
	if err != nil {
		return fmt.Errorf("remote reboot command failed (rc=%d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (s *SSHClient) StreamOut(ctx context.Context, remoteCmd string, consumer func(io.Reader) error) error {
	if err := RequireTools("ssh"); err != nil {
		return err
	}
	return s.withAskpass(func(env map[string]string) error {
		args := append(s.opts(false), s.target(), remoteCmd)
		cmd := exec.CommandContext(ctx, "ssh", args...)
		if len(env) > 0 {
			cmd.Env = os.Environ()
			for k, v := range env {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		consErr := consumer(stdout)
		waitErr := cmd.Wait()
		if consErr != nil {
			return consErr
		}
		if waitErr != nil {
			return fmt.Errorf("ssh stream failed: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
		}
		return nil
	})
}

func (s *SSHClient) SendFile(ctx context.Context, localPath, remotePath string) error {
	if err := RequireTools("scp"); err != nil {
		return err
	}
	args := append([]string{"-O"}, s.opts(true)...)
	args = append(args, localPath, s.target()+":"+remotePath)
	var res CmdResult
	err := s.withAskpass(func(env map[string]string) error {
		var runErr error
		res, runErr = RunCmdEnv(ctx, s.Log, env, "scp", args...)
		return runErr
	})
	if err != nil {
		return fmt.Errorf("scp upload failed (rc=%d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (s *SSHClient) FetchFile(ctx context.Context, remotePath, localPath string) error {
	f, err := os.OpenFile(localPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return s.StreamOut(ctx, "cat "+remotePath, func(r io.Reader) error {
		_, cpErr := io.Copy(f, r)
		return cpErr
	})
}

func (s *SSHClient) Alive(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, err := s.Run(probeCtx, "true")
	return err == nil
}

func (s *SSHClient) Wait(ctx context.Context, maxWait time.Duration, label string) error {
	if s.Log != nil {
		s.Log.Info("Waiting up to %s for %s ...", maxWait, label)
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.Alive(ctx) {
			if s.Log != nil {
				s.Log.OK("%s is reachable", label)
			}
			return nil
		}
		time.Sleep(4 * time.Second)
	}
	return fmt.Errorf("timed out waiting for %s", label)
}

var devRegex = regexp.MustCompile(`\bdev\s+(\S+)`)

func RouteInterface(ctx context.Context, log *logx.Logger, host string) string {
	res, _ := RunCmd(ctx, log, "ip", "route", "get", host)
	if m := devRegex.FindStringSubmatch(res.Stdout); len(m) == 2 {
		return m[1]
	}
	return ""
}

func IsWireless(iface string) bool {
	if iface == "" {
		return false
	}
	fi, err := os.Stat(filepath.Join("/sys/class/net", iface, "wireless"))
	return err == nil && fi.IsDir()
}

func HasSubnetIP(ctx context.Context, log *logx.Logger, iface, prefix string) bool {
	if iface == "" || prefix == "" {
		return false
	}
	res, _ := RunCmd(ctx, log, "ip", "-4", "-o", "addr", "show", iface)
	for _, field := range strings.Fields(res.Stdout) {
		if strings.HasPrefix(field, prefix) {
			return true
		}
	}
	return false
}

// SubnetPrefix returns the /24 IPv4 prefix ("a.b.c.") for an IPv4 address string.
func SubnetPrefix(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.", ip[0], ip[1], ip[2])
}

// DefaultWiredIface detects an active physical wired NIC from /sys/class/net.
func DefaultWiredIface() string { return defaultNetIface(false) }

// DefaultWirelessIface detects an active wireless NIC from /sys/class/net.
func DefaultWirelessIface() string { return defaultNetIface(true) }

func defaultNetIface(wantWireless bool) string {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return ""
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)

	var fallback string
	for _, name := range names {
		if name == "" || name == "lo" {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", name, "device")); err != nil {
			continue
		}
		if IsWireless(name) != wantWireless {
			continue
		}
		stateBytes, err := os.ReadFile(filepath.Join("/sys/class/net", name, "operstate"))
		if err == nil && strings.TrimSpace(string(stateBytes)) == "up" {
			return name
		}
		if fallback == "" {
			fallback = name
		}
	}
	return fallback
}

func TailscaleStatus(ctx context.Context, log *logx.Logger) (bool, string) {
	res, err := RunCmd(ctx, log, "tailscale", "status", "--json")
	if err != nil && res.ExitCode == -1 {
		return false, "unavailable"
	}
	var payload struct {
		BackendState string `json:"BackendState"`
	}
	if jerr := json.Unmarshal([]byte(res.Stdout), &payload); jerr != nil || payload.BackendState == "" {
		return false, "stopped/unavailable"
	}
	return payload.BackendState == "Running", payload.BackendState
}
