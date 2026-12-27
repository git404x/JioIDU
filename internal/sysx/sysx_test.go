package sysx

import (
	"context"
	"slices"
	"testing"
)

func TestParallelPreservesOrder(t *testing.T) {
	in := []int{2, 4, 6, 8}
	out, err := Parallel(context.Background(), in, func(_ context.Context, v int) (int, error) {
		return v * v, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{4, 16, 36, 64}
	if !slices.Equal(out, want) {
		t.Fatalf("got %v, want %v", out, want)
	}
}

func TestSSHClientOptsKeyAndNone(t *testing.T) {
	keyClient := &SSHClient{Host: "192.168.31.1", KeyPath: "/tmp/k"}
	opts := keyClient.opts(false)
	if !slices.Contains(opts, "/tmp/k") || !slices.Contains(opts, "LogLevel=ERROR") {
		t.Fatalf("unexpected key ssh opts: %v", opts)
	}
	empty := ""
	noneClient := &SSHClient{Host: "192.168.1.1", Password: &empty}
	if !slices.Contains(noneClient.opts(false), "PreferredAuthentications=none") {
		t.Fatalf("expected none auth option")
	}
}

func TestSubnetPrefix(t *testing.T) {
	if got := SubnetPrefix("10.10.20.1"); got != "10.10.20." {
		t.Fatalf("got %q, want 10.10.20.", got)
	}
	if got := SubnetPrefix("192.168.1.1"); got != "192.168.1." {
		t.Fatalf("got %q, want 192.168.1.", got)
	}
	if got := SubnetPrefix("not-an-ip"); got != "" {
		t.Fatalf("expected empty prefix for invalid IP, got %q", got)
	}
}
