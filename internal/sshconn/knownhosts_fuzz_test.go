package sshconn

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func FuzzKnownHostsEntry(f *testing.F) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c"
	f.Add("web "+key, "web:22")
	f.Add("!db,*,[::1]:2222 "+key, "db:22")
	f.Add("@revoked * "+key, "other:2222")
	f.Add("@other web "+key, "web:22")
	f.Add("@revoked * ssh-ed25519 bad", "web:22")
	f.Add("|1|aaa|bbb "+key, "127.0.0.1:22")
	f.Fuzz(func(t *testing.T, line, addr string) {
		// addLine is called for one scanner token after blank/comment filtering.
		if len(line) > 4096 || len(addr) > 255 || strings.Contains(line, "\n") {
			return
		}
		line = strings.Trim(line, " \t")
		if line == "" || line[0] == '#' {
			return
		}
		k := &KnownHosts{caLines: make(map[int]bool), revoked: make(map[string]knownhosts.KnownKey)}
		if err := k.addLine(1, []byte(line)); err != nil {
			if len(k.entries) != 0 || len(k.caLines) != 0 || len(k.revoked) != 0 {
				t.Fatal("rejected line changed trust state")
			}
			return
		}
		marker, _, pub, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil || pub == nil {
			t.Fatal("accepted a malformed SSH key entry")
		}
		host, port, addrErr := net.SplitHostPort(addr)
		// Use a real remote address only for the empty-address fallback.
		remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
		if addr == "" {
			host, port, addrErr = net.SplitHostPort(remote.String())
		}
		plainErr := k.checkPlain(addr, remote, pub)
		switch marker {
		case "cert-authority":
			if plainErr == nil {
				t.Fatal("CA row authorized a bare host key")
			}
		case "revoked":
			var revoked *knownhosts.RevokedError
			if !errors.As(plainErr, &revoked) || k.matchAuthority(addr, pub) {
				t.Fatal("revoked row failed to deny key")
			}
		case "":
			if len(k.entries) != 1 || k.matchAuthority(addr, pub) {
				t.Fatal("ordinary pin changed CA trust")
			}
			want := addrErr == nil && k.entries[0].matches(host, port)
			if (plainErr == nil) != want {
				t.Fatal("plain trust differs from address match")
			}
		default:
			t.Fatal("accepted unsupported trust marker")
		}
	})
}
