package simnet_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/simnet"
	"github.com/reidentify/cory-fast-dl/pkg/transport"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func TestSimCluster_AllNodesFunctional(t *testing.T) {
	t.Parallel()

	cluster, err := simnet.NewCluster(simnet.ClusterOptions{
		PayloadSize:            256 * 1024, // 256 KiB fast test payload
		SlowProxyUsername:      "tester",
		SlowProxyPassword:      "pass123",
		SlowProxyLatency:       15 * time.Millisecond,
		SlowProxyRateBytesPerS: 2 * 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	defer func() { _ = cluster.Close() }()

	// 1. Verify Origin Range 206 Partial Content slicing
	req, _ := http.NewRequest(http.MethodGet, cluster.Origin.AssetURL("app.apk"), nil)
	req.Header.Set("Range", "bytes=100-199")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Origin Range GET: %v", err)
	}
	slice, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || len(slice) != 100 {
		t.Fatalf("expected 206 with 100 bytes, got status=%d len=%d", resp.StatusCode, len(slice))
	}
	if !bytes.Equal(slice, cluster.Origin.Payload()[100:200]) {
		t.Fatal("Range slice did not match canonical payload slice")
	}

	// 2. Verify PoisonedMirror has exact 1-byte tampering
	pResp, err := http.Get(cluster.PoisonedMirror.BaseURL() + "/files/app.apk")
	if err != nil {
		t.Fatalf("PoisonedMirror GET: %v", err)
	}
	pBytes, _ := io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()
	if len(pBytes) != int(cluster.Origin.PayloadSize()) {
		t.Fatalf("poisoned length %d != canonical %d", len(pBytes), cluster.Origin.PayloadSize())
	}
	pSum := sha256.Sum256(pBytes)
	if hex.EncodeToString(pSum[:]) == cluster.Origin.SHA256() {
		t.Fatal("expected PoisonedMirror SHA-256 to differ from Origin SHA-256")
	}
	diffCount := 0
	origBytes := cluster.Origin.Payload()
	for i := range pBytes {
		if pBytes[i] != origBytes[i] {
			diffCount++
		}
	}
	if diffCount != 1 {
		t.Fatalf("expected exact 1 tampered byte in PoisonedMirror, got %d", diffCount)
	}

	// 3. Verify WARPProxy passes RFC 1928 detection
	addr, ok := transport.DetectWARP(context.Background(), []string{cluster.SlowSOCKS5Proxy.Addr(), cluster.WARPProxy.Addr()})
	if !ok || addr != cluster.WARPProxy.Addr() {
		t.Fatalf("expected DetectWARP to select WARPProxy %s, got %q (ok=%v)", cluster.WARPProxy.Addr(), addr, ok)
	}

	// 4. Verify SlowSOCKS5Proxy relays traffic when authenticated
	socksClient, err := transport.NewHTTPClient(types.RouteConfig{
		ID:       "slow-socks",
		Kind:     types.RouteProxy,
		ProxyURL: cluster.SlowSOCKS5Proxy.ProxyURL(),
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient slow-socks: %v", err)
	}
	sResp, err := socksClient.Get(cluster.Origin.AssetURL("app.apk"))
	if err != nil {
		t.Fatalf("GET via SlowSOCKS5Proxy: %v", err)
	}
	sData, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if !bytes.Equal(sData, origBytes) || cluster.SlowSOCKS5Proxy.BytesRelayed() == 0 {
		t.Fatal("SlowSOCKS5Proxy failed to relay canonical payload")
	}
}
