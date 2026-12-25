package applet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	privateKeyFile = "id_ed25519"
	publicKeyFile  = "id_ed25519.pub"
	keyComment     = "zteplus-ssh-tunnel"
)

type keyPair struct {
	Signer    ssh.Signer
	PublicKey string
}

func loadOrCreateKeyPair(dataDir string) (*keyPair, error) {
	privPath := filepath.Join(dataDir, privateKeyFile)
	if raw, err := os.ReadFile(privPath); err == nil && len(raw) > 0 {
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("parse existing ssh key: %w", err)
		}
		pubLine := formatAuthorizedPublicKey(signer.PublicKey())
		return &keyPair{Signer: signer, PublicKey: pubLine}, nil
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return generateAndSaveKeyPair(dataDir)
}

func generateAndSaveKeyPair(dataDir string) (*keyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, keyComment)
	if err != nil {
		return nil, fmt.Errorf("marshal openssh private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(block)
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("derive ssh public key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("create ssh signer: %w", err)
	}
	pubLine := formatAuthorizedPublicKey(sshPub)

	if err := atomicWriteFile(filepath.Join(dataDir, privateKeyFile), privPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(dataDir, publicKeyFile), []byte(pubLine+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("write public key: %w", err)
	}
	return &keyPair{Signer: signer, PublicKey: pubLine}, nil
}

func formatAuthorizedPublicKey(pub ssh.PublicKey) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return line + " " + keyComment
}

// buildAuthorizedKeysLine builds a least-privilege OpenSSH authorized_keys line
// restricting the router key to remote loopback forwarding on configured ports only.
func buildAuthorizedKeysLine(pubKey string, routes []Route) string {
	pubKey = strings.TrimSpace(pubKey)
	if pubKey == "" {
		return ""
	}
	seen := make(map[string]struct{}, len(routes))
	var listens []string
	for _, r := range routes {
		if r.RemotePort < 1024 || r.RemotePort > 65535 {
			continue
		}
		bind := strings.TrimSpace(r.RemoteBind)
		if bind == "" {
			bind = "127.0.0.1"
		}
		spec := net.JoinHostPort(bind, strconv.Itoa(r.RemotePort))
		if _, ok := seen[spec]; ok {
			continue
		}
		seen[spec] = struct{}{}
		listens = append(listens, spec)
	}
	sort.Strings(listens)

	opts := []string{"restrict", "port-forwarding"}
	for _, spec := range listens {
		opts = append(opts, fmt.Sprintf(`permitlisten="%s"`, spec))
	}
	return strings.Join(opts, ",") + " " + pubKey
}

var errHostKeyProbeCaptured = errors.New("host key captured")

// probeSSHHostKey connects to an SSH server solely to fetch its host public key
// fingerprint (TOFU) without attempting authentication.
func probeSSHHostKey(ctx context.Context, host string, port int) (*HostKeyProbeResult, error) {
	host = strings.TrimSpace(host)
	if err := validateHostInput(host); err != nil {
		return nil, fmt.Errorf("服务器地址无效: %w", err)
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("SSH 端口必须在 1–65535 之间")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	var dialer net.Dialer
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	defer conn.Close()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	var captured ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User: "probe",
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			captured = key
			return errHostKeyProbeCaptured
		},
		Timeout: 8 * time.Second,
	}

	c, _, _, handshakeErr := ssh.NewClientConn(conn, addr, cfg)
	if c != nil {
		_ = c.Close()
	}
	if captured == nil {
		if handshakeErr != nil {
			return nil, fmt.Errorf("SSH 握手失败: %w", handshakeErr)
		}
		return nil, errors.New("未收到服务器 SSH 公钥")
	}
	return &HostKeyProbeResult{
		Host:              host,
		Port:              port,
		KeyType:           captured.Type(),
		FingerprintSHA256: ssh.FingerprintSHA256(captured),
		LatencyMs:         time.Since(start).Milliseconds(),
	}, nil
}
