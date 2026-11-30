package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashhog/blockbrew/internal/consensus"
	"github.com/hashhog/blockbrew/internal/p2p"
)

const prunedServicesChildEnv = "BLOCKBREW_PRUNED_SERVICES_CHILD_ARGS"

func TestPrunedServicesNodeChild(t *testing.T) {
	raw := os.Getenv(prunedServicesChildEnv)
	if raw == "" {
		t.Skip("helper for TestPrunedServicesE2E_*")
	}
	os.Args = append([]string{"blockbrew"}, strings.Split(raw, "\x1f")...)
	flag.CommandLine = flag.NewFlagSet("blockbrew", flag.ExitOnError)
	cfg := parseFlags()
	if err := run(cfg, consensus.RegtestParams()); err != nil {
		fmt.Fprintf(os.Stderr, "node exit error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func freeLocalPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type e2eNodeHandle struct {
	cmd     *exec.Cmd
	p2pAddr string
	rpcAddr string
	dataDir string
	out     *bytes.Buffer
}

func startRegtestNode(t *testing.T, baseDir string, extraArgs ...string) *e2eNodeHandle {
	t.Helper()
	p2pAddr := freeLocalPort(t)
	rpcAddr := freeLocalPort(t)
	args := []string{
		"-network=regtest",
		"-datadir=" + baseDir,
		"-listen=" + p2pAddr,
		"-rpcbind=" + rpcAddr,
		"-metricsport=0",
		"-nodnsseed",
		"-fixedseeds=0",
		"-discover=false",
	}
	args = append(args, extraArgs...)

	cmd := exec.Command(os.Args[0], "-test.run=^TestPrunedServicesNodeChild$")
	cmd.Env = append(os.Environ(), prunedServicesChildEnv+"="+strings.Join(args, "\x1f"))
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child node: %v", err)
	}

	h := &e2eNodeHandle{
		cmd:     cmd,
		p2pAddr: p2pAddr,
		rpcAddr: rpcAddr,
		dataDir: filepath.Join(baseDir, "regtest"),
		out:     &out,
	}

	// Wait for RPC cookie and getnetworkinfo to answer.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(h.dataDir, ".cookie")); err == nil {
			if _, err := h.rpcCall("getblockcount", []interface{}{}); err == nil {
				return h
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Fatalf("child node did not become ready within 20s; output:\n%s", out.String())
	return nil
}

func (h *e2eNodeHandle) stop(t *testing.T) {
	t.Helper()
	_, _ = h.rpcCall("stop", []interface{}{})
	done := make(chan error, 1)
	go func() { done <- h.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		_ = h.cmd.Process.Kill()
		<-done
		t.Fatalf("child node did not stop within 15s; output:\n%s", h.out.String())
	}
}

func (h *e2eNodeHandle) rpcCall(method string, params interface{}) (json.RawMessage, error) {
	cookieBytes, err := os.ReadFile(filepath.Join(h.dataDir, ".cookie"))
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(strings.TrimSpace(string(cookieBytes)), ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("malformed cookie")
	}

	reqBody, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "1.0",
		"id":      "e2e",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", "http://"+h.rpcAddr+"/", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(parts[0], parts[1])
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var rpcResp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode rpc response %q: %w", string(body), err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("rpc %s error %d: %s", method, rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, nil
}

// probePeerVersionServices performs a v1 P2P version handshake against the
// listening node and returns the Services field from the node's VERSION message.
func (h *e2eNodeHandle) probePeerVersionServices(t *testing.T) uint64 {
	t.Helper()
	conn, err := net.DialTimeout("tcp", h.p2pAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial P2P %s: %v", h.p2pAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	clientVer := &p2p.MsgVersion{
		ProtocolVersion: p2p.ProtocolVersion,
		Services:        p2p.ServiceNodeNetwork | p2p.ServiceNodeWitness,
		Timestamp:       time.Now().Unix(),
		Nonce:           0x123456789abcdef0,
		UserAgent:       "/test-probe:0.1/",
		StartHeight:     0,
		Relay:           true,
	}
	if err := p2p.WriteMessage(conn, p2p.RegtestMagic, clientVer); err != nil {
		t.Fatalf("write client version: %v", err)
	}
	msg, err := p2p.ReadMessage(conn, p2p.RegtestMagic)
	if err != nil {
		t.Fatalf("read node version: %v", err)
	}
	ver, ok := msg.(*p2p.MsgVersion)
	if !ok {
		t.Fatalf("expected *p2p.MsgVersion, got %T", msg)
	}
	return ver.Services
}

func (h *e2eNodeHandle) probeNetworkInfo(t *testing.T) (uint64, string, []string) {
	t.Helper()
	raw, err := h.rpcCall("getnetworkinfo", []interface{}{})
	if err != nil {
		t.Fatalf("getnetworkinfo: %v", err)
	}
	var info struct {
		LocalServices      string   `json:"localservices"`
		LocalServicesNames []string `json:"localservicesnames"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal getnetworkinfo: %v", err)
	}
	bits, err := strconv.ParseUint(info.LocalServices, 16, 64)
	if err != nil {
		t.Fatalf("parse localservices %q: %v", info.LocalServices, err)
	}
	return bits, info.LocalServices, info.LocalServicesNames
}

func TestPrunedServicesE2E_FullUnprunedAndMissingBlock1Body(t *testing.T) {
	const (
		wantFull    = p2p.ServiceNodeNetwork | p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2 // 0x0C09
		wantLimited = p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2                          // 0x0C08
	)
	fullNames := []string{"NETWORK", "WITNESS", "NETWORK_LIMITED", "P2P_V2"}
	limitedNames := []string{"WITNESS", "NETWORK_LIMITED", "P2P_V2"}

	baseDir := t.TempDir()

	// 1. Fresh unpruned datadir at height 0 (-prune=0): NODE_NETWORK set.
	node := startRegtestNode(t, baseDir)
	p2pSvc := node.probePeerVersionServices(t)
	rpcSvc, rpcHex, rpcNames := node.probeNetworkInfo(t)
	if p2pSvc != wantFull {
		node.stop(t)
		t.Fatalf("height 0 unpruned: P2P VERSION Services = 0x%X, want 0x%X", p2pSvc, wantFull)
	}
	if rpcSvc != wantFull || rpcHex != fmt.Sprintf("%016x", wantFull) || !reflect.DeepEqual(rpcNames, fullNames) {
		node.stop(t)
		t.Fatalf("height 0 unpruned: getnetworkinfo = %s %v, want %016x %v", rpcHex, rpcNames, wantFull, fullNames)
	}

	// 2. Mine 3 blocks so height >= 1 with block 1 body present (-prune=0): NODE_NETWORK still set.
	if _, err := node.rpcCall("generatetoaddress", []interface{}{3, "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"}); err != nil {
		node.stop(t)
		t.Fatalf("generatetoaddress: %v", err)
	}
	p2pSvc = node.probePeerVersionServices(t)
	rpcSvc, rpcHex, rpcNames = node.probeNetworkInfo(t)
	if p2pSvc != wantFull {
		node.stop(t)
		t.Fatalf("height 3 with block 1 body: P2P VERSION Services = 0x%X, want 0x%X", p2pSvc, wantFull)
	}
	if rpcSvc != wantFull || rpcHex != fmt.Sprintf("%016x", wantFull) || !reflect.DeepEqual(rpcNames, fullNames) {
		node.stop(t)
		t.Fatalf("height 3 with block 1 body: getnetworkinfo = %s %v, want %016x %v", rpcHex, rpcNames, wantFull, fullNames)
	}
	node.stop(t)

	// 3. Remove blk00000.dat (block 1's body is now absent on disk) and restart
	//    with -prune=0: simulates a snapshot/pruned floor datadir.
	blk0 := filepath.Join(baseDir, "regtest", "blocks", "blk00000.dat")
	if err := os.Remove(blk0); err != nil {
		t.Fatalf("remove %s: %v", blk0, err)
	}

	node2 := startRegtestNode(t, baseDir)
	defer node2.stop(t)

	p2pSvc = node2.probePeerVersionServices(t)
	rpcSvc, rpcHex, rpcNames = node2.probeNetworkInfo(t)
	if p2pSvc != wantLimited {
		t.Errorf("missing block 1 body (-prune=0): P2P VERSION Services = 0x%X, want 0x%X (NODE_NETWORK cleared)", p2pSvc, wantLimited)
	}
	if rpcSvc != wantLimited || rpcHex != fmt.Sprintf("%016x", wantLimited) || !reflect.DeepEqual(rpcNames, limitedNames) {
		t.Errorf("missing block 1 body (-prune=0): getnetworkinfo = %s %v, want %016x %v", rpcHex, rpcNames, wantLimited, limitedNames)
	}
}

func TestPrunedServicesE2E_ExplicitPruneFlagClearsNodeNetwork(t *testing.T) {
	const wantLimited = p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2 // 0x0C08
	limitedNames := []string{"WITNESS", "NETWORK_LIMITED", "P2P_V2"}

	for _, pruneArg := range []string{"-prune=550", "-prune=1"} {
		t.Run(pruneArg, func(t *testing.T) {
			node := startRegtestNode(t, t.TempDir(), pruneArg)
			defer node.stop(t)

			p2pSvc := node.probePeerVersionServices(t)
			rpcSvc, rpcHex, rpcNames := node.probeNetworkInfo(t)
			if p2pSvc != wantLimited {
				t.Errorf("%s: P2P VERSION Services = 0x%X, want 0x%X (NODE_NETWORK cleared)", pruneArg, p2pSvc, wantLimited)
			}
			if rpcSvc != wantLimited || rpcHex != fmt.Sprintf("%016x", wantLimited) || !reflect.DeepEqual(rpcNames, limitedNames) {
				t.Errorf("%s: getnetworkinfo = %s %v, want %016x %v", pruneArg, rpcHex, rpcNames, wantLimited, limitedNames)
			}
		})
	}
}
