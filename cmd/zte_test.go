package main

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"zte-telnet/internal/pwn"
)

var (
	testClientMAC = []byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	testServerMAC = []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
)

type fakeONU struct {
	t                   *testing.T
	branch              string
	reRand              int
	clientMAC           []byte
	serverMAC           []byte
	rand60              int
	randSeen            bool
	failRequestModeOnce bool
	requestModeCalls    int
	staleAuthOnce       bool
	sendInfoCalls       int
	authCalls           int
	factoryCalls        int
}

func (f *fakeONU) seed() int {
	switch f.branch {
	case pwn.BranchC, pwn.BranchB:
		return pwn.CalcSeed(f.rand60, []byte(strconv.Itoa(f.reRand)))
	case pwn.BranchA:
		return f.rand60
	default:
		return 0
	}
}

func (f *fakeONU) fail(format string, args ...interface{}) {
	f.t.Errorf(format, args...)
}

func (f *fakeONU) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.fail("read request body: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	switch r.URL.Path {
	case "/webFac":
		f.handleWebFac(w, body)
	case "/webFacEntry":
		f.handleEntry(w, body)
	default:
		f.fail("unexpected path %q", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeONU) handleWebFac(w http.ResponseWriter, body []byte) {
	switch {
	case bytes.Equal(body, []byte("SendSq.gch")):
		w.WriteHeader(http.StatusOK)
	case bytes.Equal(body, []byte("RequestFactoryMode.gch")):
		f.requestModeCalls++
		if f.failRequestModeOnce && f.requestModeCalls == 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	case bytes.HasPrefix(body, []byte("SendSq.gch?rand=")):
		text := strings.TrimSpace(string(body))
		value := strings.TrimPrefix(text, "SendSq.gch?rand=")
		rand60, err := strconv.Atoi(value)
		if err != nil {
			f.fail("bad SendSq rand value %q: %v", value, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.rand60 = rand60
		f.randSeen = true
		w.WriteHeader(http.StatusOK)
		switch f.branch {
		case pwn.BranchC:
			fmt.Fprintf(w, "re_rand=%d&0&", f.reRand)
			_, _ = w.Write(f.serverMAC)
		case pwn.BranchB:
			fmt.Fprintf(w, "newrand=%d", f.reRand)
		case pwn.BranchA:
			_, _ = w.Write([]byte("ok"))
		case "M":
			fmt.Fprintf(w, "mipsrand=%d", f.reRand)
		}
	default:
		f.fail("unexpected /webFac request %q", body)
		w.WriteHeader(http.StatusBadRequest)
	}
}

func decryptRaw(block cipher.Block, data []byte) []byte {
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += block.BlockSize() {
		block.Decrypt(out[i:i+block.BlockSize()], data[i:i+block.BlockSize()])
	}
	return out
}

func (f *fakeONU) handleEntry(w http.ResponseWriter, body []byte) {
	if len(body) == 0 || len(body)%16 != 0 {
		f.fail("encrypted request length %d is invalid", len(body))
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !f.randSeen {
		f.fail("webFacEntry called before SendSq")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	seed := f.seed()
	block, err := pwn.GenerateAesKey(f.branch, seed)
	if err != nil {
		f.fail("derive AES key: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	plain := decryptRaw(block, body)
	text := bytes.TrimRight(plain, "\x00")

	switch {
	case bytes.HasPrefix(plain, []byte("SendInfo.gch?info=")):
		f.handleSendInfo(w, plain, seed)
	case bytes.HasPrefix(text, []byte("CheckLoginAuth.gch?time")):
		f.handleAuth(w, text, block)
	case bytes.HasPrefix(text, []byte("FactoryMode.gch?time")):
		f.handleFactoryMode(w, text, block)
	default:
		f.fail("unexpected decrypted /webFacEntry request %q", text)
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (f *fakeONU) handleSendInfo(w http.ResponseWriter, plain []byte, seed int) {
	f.sendInfoCalls++
	if f.branch == pwn.BranchA {
		f.fail("A branch must skip SendInfo")
	}
	if !f.randSeen {
		f.fail("no rand seen")
	}
	switch f.branch {
	case pwn.BranchC:
		const prefix = "SendInfo.gch?info=34|"
		if !bytes.HasPrefix(plain, []byte(prefix)) {
			f.fail("C-branch SendInfo prefix = %q, want %q", plain, prefix)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw := plain[len(prefix):]
		if len(raw) < 34*4 {
			f.fail("C-branch SendInfo body = %d bytes, want at least %d", len(raw), 34*4)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, b := range raw[34*4:] {
			if b != 0 {
				f.fail("C-branch SendInfo has nonzero trailing byte 0x%02X", b)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		words := make([]int, 34)
		for i := range words {
			words[i] = int(binary.LittleEndian.Uint32(raw[i*4 : (i+1)*4]))
		}
		if !pwn.VerifyDoCheckClient(words, f.clientMAC, seed, f.serverMAC) {
			f.fail("C-branch SendInfo failed device-side check")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case pwn.BranchB:
		const prefix = "SendInfo.gch?info=12|"
		if !bytes.HasPrefix(plain, []byte(prefix)) {
			f.fail("B-branch SendInfo prefix = %q, want %q", plain, prefix)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw := plain[len(prefix):]
		if len(raw) < 12*4 {
			f.fail("B-branch SendInfo body = %d bytes, want at least %d", len(raw), 12*4)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, b := range raw[12*4:] {
			if b != 0 {
				f.fail("B-branch SendInfo has nonzero trailing byte 0x%02X", b)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		words := make([]int, 12)
		for i := range words {
			words[i] = int(binary.LittleEndian.Uint32(raw[i*4 : (i+1)*4]))
		}
		if !pwn.VerifyMagicSendInfo(words, f.clientMAC) {
			f.fail("B-branch SendInfo failed magic check")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	default:
		f.fail("unexpected SendInfo on branch %q", f.branch)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (f *fakeONU) handleAuth(w http.ResponseWriter, plain []byte, block cipher.Block) {
	f.authCalls++
	version := "50"
	if f.branch == pwn.BranchC {
		version = "76"
	}
	text := string(plain)
	expectedSuffix := fmt.Sprintf("&version%s&user=CUAdmin&pass=CUAdmin", version)
	if !strings.HasPrefix(text, "CheckLoginAuth.gch?time") || !strings.Contains(text, expectedSuffix) {
		f.fail("unexpected CheckLoginAuth request %q", text)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	rest := strings.TrimPrefix(text, "CheckLoginAuth.gch?time")
	idx := strings.IndexByte(rest, '&')
	if idx <= 0 || !allDigits(rest[:idx]) {
		f.fail("CheckLoginAuth time field is invalid: %q", text)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if f.staleAuthOnce && f.authCalls == 1 {
		f.writePlain(w, block, http.StatusBadRequest, []byte("State_WebFac"))
		return
	}
	f.writePlain(w, block, http.StatusOK, []byte("FactoryMode.gch"))
}

func (f *fakeONU) handleFactoryMode(w http.ResponseWriter, plain []byte, block cipher.Block) {
	f.factoryCalls++
	text := string(plain)
	if !strings.HasPrefix(text, "FactoryMode.gch?time") || !strings.Contains(text, "&mode=2&user=notused") {
		f.fail("unexpected FactoryMode request %q", text)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	rest := strings.TrimPrefix(text, "FactoryMode.gch?time")
	idx := strings.IndexByte(rest, '&')
	if idx <= 0 || !allDigits(rest[:idx]) {
		f.fail("FactoryMode time field is invalid: %q", text)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.writePlain(w, block, http.StatusOK, []byte("FactoryMode.gch?user=telecomadmin&pass=nE7jA%5m"))
}

func (f *fakeONU) writePlain(w http.ResponseWriter, block cipher.Block, status int, plain []byte) {
	key, err := pwn.GenerateAesKey(f.branch, f.seed())
	if err != nil {
		f.fail("derive AES key for reply: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	ct, err := pwn.EncryptAES(key, plain)
	if err != nil {
		f.fail("encrypt reply: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(ct)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func setupFakeONU(t *testing.T, f *fakeONU) {
	t.Helper()
	f.t = t
	prevOpt := opt
	prevSettle := settleDelay
	prevRetry := stateRetryDelay
	opt = Options{
		Username: "CUAdmin",
		Password: "CUAdmin",
		MAC:      "00:07:29:55:35:57",
	}
	settleDelay = 0
	stateRetryDelay = 0
	srv := httptest.NewServer(f)
	opt.Addr = srv.URL
	t.Cleanup(func() {
		srv.Close()
		opt = prevOpt
		settleDelay = prevSettle
		stateRetryDelay = prevRetry
	})
}

func TestOpenTelnetBranches(t *testing.T) {
	cases := []struct {
		branch       string
		sendInfoCall int
	}{
		{pwn.BranchA, 0},
		{pwn.BranchB, 1},
		{pwn.BranchC, 1},
	}
	for _, tc := range cases {
		t.Run(tc.branch, func(t *testing.T) {
			f := &fakeONU{
				branch:    tc.branch,
				reRand:    42,
				clientMAC: testClientMAC,
				serverMAC: testServerMAC,
			}
			setupFakeONU(t, f)
			if err := openTelnet(testClientMAC); err != nil {
				t.Fatalf("openTelnet() error: %v", err)
			}
			if f.requestModeCalls != 1 {
				t.Errorf("RequestFactoryMode calls = %d, want 1", f.requestModeCalls)
			}
			if f.sendInfoCalls != tc.sendInfoCall {
				t.Errorf("SendInfo calls = %d, want %d", f.sendInfoCalls, tc.sendInfoCall)
			}
			if f.authCalls != 1 || f.factoryCalls != 1 {
				t.Errorf("auth/factory calls = %d/%d, want 1/1", f.authCalls, f.factoryCalls)
			}
		})
	}
}

func TestOpenTelnetUnsupportedM(t *testing.T) {
	f := &fakeONU{
		branch:    "M",
		reRand:    42,
		clientMAC: testClientMAC,
		serverMAC: testServerMAC,
	}
	setupFakeONU(t, f)
	err := openTelnet(testClientMAC)
	if !errors.Is(err, pwn.ErrUnsupportedMBranch) {
		t.Fatalf("openTelnet() error = %v, want ErrUnsupportedMBranch", err)
	}
	if f.sendInfoCalls != 0 || f.authCalls != 0 || f.factoryCalls != 0 {
		t.Errorf("M branch made encrypted calls: sendInfo=%d auth=%d factory=%d",
			f.sendInfoCalls, f.authCalls, f.factoryCalls)
	}
}

func TestOpenTelnetRetriesStaleRequestFactoryMode(t *testing.T) {
	f := &fakeONU{
		branch:              pwn.BranchC,
		reRand:              42,
		clientMAC:           testClientMAC,
		serverMAC:           testServerMAC,
		failRequestModeOnce: true,
	}
	setupFakeONU(t, f)
	if err := openTelnet(testClientMAC); err != nil {
		t.Fatalf("openTelnet() error: %v", err)
	}
	if f.requestModeCalls != 2 {
		t.Errorf("RequestFactoryMode calls = %d, want 2", f.requestModeCalls)
	}
	if f.sendInfoCalls != 1 || f.authCalls != 1 || f.factoryCalls != 1 {
		t.Errorf("calls after retry: sendInfo=%d auth=%d factory=%d, want 1/1/1",
			f.sendInfoCalls, f.authCalls, f.factoryCalls)
	}
}

func TestOpenTelnetRetriesStaleAuth(t *testing.T) {
	f := &fakeONU{
		branch:        pwn.BranchC,
		reRand:        42,
		clientMAC:     testClientMAC,
		serverMAC:     testServerMAC,
		staleAuthOnce: true,
	}
	setupFakeONU(t, f)
	if err := openTelnet(testClientMAC); err != nil {
		t.Fatalf("openTelnet() error: %v", err)
	}
	if f.authCalls != 2 {
		t.Errorf("CheckLoginAuth calls = %d, want 2", f.authCalls)
	}
	if f.sendInfoCalls != 2 || f.factoryCalls != 1 {
		t.Errorf("calls after retry: sendInfo=%d factory=%d, want 2/1",
			f.sendInfoCalls, f.factoryCalls)
	}
}
