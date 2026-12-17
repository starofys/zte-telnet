package pwn

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand"
	"strings"
	"testing"
)

func TestCalcSeedVectors(t *testing.T) {
	cases := []struct {
		rand60 int
		field  string
		want   int
	}{
		{0, "0", 0},
		{17, "42", 41},
		{17, "-1", 56},
		{37, "42", 21},
		{59, "123", 30},
	}
	for _, tc := range cases {
		if got := CalcSeed(tc.rand60, []byte(tc.field)); got != tc.want {
			t.Errorf("CalcSeed(%d, %q) = %d, want %d", tc.rand60, tc.field, got, tc.want)
		}
	}
}

func TestDetectBranch(t *testing.T) {
	cases := []struct {
		body    string
		want    string
		wantErr error
	}{
		{"re_rand=42&seed&mac", BranchC, nil},
		{"newrand=42", BranchB, nil},
		{"mipsrand=42", "", ErrUnsupportedMBranch},
		{"ok", BranchA, nil},
	}
	for _, tc := range cases {
		got, err := DetectBranch([]byte(tc.body))
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("DetectBranch(%q) error = %v, want %v", tc.body, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("DetectBranch(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
}

func TestParseReRandResponse(t *testing.T) {
	mac := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	body := append([]byte("re_rand=42&30&"), mac...)
	body = append(body, []byte("trailing")...)

	seed, gotMAC, err := ParseReRandResponse(body, 17)
	if err != nil {
		t.Fatalf("ParseReRandResponse returned error: %v", err)
	}
	if seed != 41 {
		t.Errorf("seed = %d, want 41", seed)
	}
	if !bytes.Equal(gotMAC, mac) {
		t.Errorf("MAC = %x, want %x", gotMAC, mac)
	}

	badCases := [][]byte{
		[]byte("newrand=42"),
		[]byte("re_rand=42&30"),
		append([]byte("re_rand=42&30&"), mac[:4]...),
	}
	for _, bad := range badCases {
		if _, _, err := ParseReRandResponse(bad, 17); err == nil {
			t.Errorf("ParseReRandResponse(%q) did not return an error", bad)
		}
	}
}

func TestParseNewRandResponse(t *testing.T) {
	seed, err := ParseNewRandResponse([]byte("newrand=42\r\n"), 17)
	if err != nil || seed != 41 {
		t.Fatalf("ParseNewRandResponse() = (%d, %v), want (41, nil)", seed, err)
	}
	if _, err := ParseNewRandResponse([]byte("re_rand=42"), 17); err == nil {
		t.Error("ParseNewRandResponse accepted a response without newrand=")
	}
}

func TestKeyPoolNames(t *testing.T) {
	if len(KEY_POOL) != 96 {
		t.Fatalf("KEY_POOL length = %d, want 96", len(KEY_POOL))
	}
	for _, name := range []string{"init", "ksB", "kgA"} {
		pool, ok := keyPools[name]
		if !ok {
			t.Errorf("key pool %q is missing", name)
			continue
		}
		if len(pool) != 96 {
			t.Errorf("key pool %q length = %d, want 96", name, len(pool))
		}
	}
	if !bytes.Equal(keyPools["kgA"], KEY_POOL) {
		t.Error("kgA pool does not reference the original KEY_POOL bytes")
	}
}

func TestDeriveKeyVectors(t *testing.T) {
	cases := []struct {
		pool string
		seed int
		want string
	}{
		{"kgA", 0, "3996d074b9e7e092bded34d6b2e0dce1e67270d696f1d377"},
		{"kgA", 41, "888a447be9d250bfc0745bbde62b02e7ada1dd7041569101"},
		{"ksB", 5, "97e092b48dd4c6a285ccb1d64271f6b68193671044596a2f"},
		{"init", 20, "c136227ad6725e690f5bd0e6b98c7ae9f789cbdee098ba54"},
	}
	for _, tc := range cases {
		got, err := deriveKey(tc.pool, tc.seed, 24)
		if err != nil {
			t.Fatalf("deriveKey(%q, %d): %v", tc.pool, tc.seed, err)
		}
		if hex.EncodeToString(got) != tc.want {
			t.Errorf("deriveKey(%q, %d) = %x, want %s", tc.pool, tc.seed, got, tc.want)
		}
	}

	if _, err := deriveKey("kgA", -1, 24); err == nil {
		t.Error("deriveKey accepted a negative seed")
	}
	if _, err := deriveKey("kgA", 72, 24); err == nil {
		t.Error("deriveKey accepted seed 72")
	}
	if _, err := deriveKey("kgA", 71, 24); err != nil {
		t.Errorf("deriveKey rejected seed 71: %v", err)
	}
	if _, err := deriveKey("missing", 0, 24); err == nil {
		t.Error("deriveKey accepted an unknown pool")
	}
	if _, err := GenerateAesKey("M", 0); err == nil {
		t.Error("GenerateAesKey accepted the unsupported M branch")
	}
}

func TestBuildV3SendInfo(t *testing.T) {
	serverMAC := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	clientMAC := []byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	rng := rand.New(rand.NewSource(1))

	plain, words, err := BuildV3SendInfo(serverMAC, clientMAC, rng)
	if err != nil {
		t.Fatalf("BuildV3SendInfo returned error: %v", err)
	}
	if len(words) != v3WordCount {
		t.Fatalf("words = %d, want %d", len(words), v3WordCount)
	}
	const prefix = "SendInfo.gch?info=34|"
	if !strings.HasPrefix(plain, prefix) {
		t.Fatalf("payload does not start with %q: %q", prefix, plain[:min(len(plain), len(prefix))])
	}
	raw := []byte(strings.TrimPrefix(plain, prefix))
	if len(raw) != v3WordCount*4 {
		t.Fatalf("payload body = %d bytes, want %d", len(raw), v3WordCount*4)
	}
	for i, word := range words {
		got := binary.LittleEndian.Uint32(raw[i*4 : (i+1)*4])
		if got != uint32(word) {
			t.Errorf("word %d encoded as %d, want %d", i, got, word)
		}
	}

	processedWord0 := powMod(words[0], headerDecodeExp, headerDecodeMod)
	processedWord1 := powMod(words[1], headerDecodeExp, headerDecodeMod)
	processedWord2 := powMod(words[2], headerDecodeExp, headerDecodeMod)
	processedWord3 := powMod(words[3], headerDecodeExp, headerDecodeMod)
	if processedWord0 != 0 || processedWord2 != 0 {
		t.Errorf("decoded header scalar words = %d, %d, want 0, 0", processedWord0, processedWord2)
	}
	if processedWord1 <= 1 || processedWord3 <= 255 {
		t.Errorf("decoded RSA key looks invalid: D=%d N=%d", processedWord1, processedWord3)
	}

	expectedDataPrefix := make([]byte, 0, 24)
	expectedDataPrefix = append(expectedDataPrefix, serverMAC...)
	expectedDataPrefix = append(expectedDataPrefix, clientMAC...)
	expectedDataPrefix = append(expectedDataPrefix, macConstA...)
	expectedDataPrefix = append(expectedDataPrefix, macConstB...)
	decodedPrefix := make([]byte, 0, 24)
	for i := 0; i < 24; i++ {
		decodedPrefix = append(decodedPrefix, byte(powMod(words[4+i], processedWord1, processedWord3)&0xFF))
	}
	if !bytes.Equal(decodedPrefix, expectedDataPrefix) {
		t.Errorf("decoded data prefix = %x, want %x", decodedPrefix, expectedDataPrefix)
	}

	if !VerifyDoCheckClient(words, clientMAC, 17, serverMAC) {
		t.Error("VerifyDoCheckClient rejected a valid payload")
	}
	if VerifyDoCheckClient(words, []byte{1, 2, 3, 4, 5, 6}, 17, serverMAC) {
		t.Error("VerifyDoCheckClient accepted a wrong client MAC")
	}
	if VerifyDoCheckClient(words, clientMAC, 17, []byte{1, 2, 3, 4, 5, 6}) {
		t.Error("VerifyDoCheckClient accepted a wrong device MAC")
	}
	tampered := append([]int(nil), words...)
	tampered[4]++ // first word of the client MAC block
	if VerifyDoCheckClient(tampered, clientMAC, 17, serverMAC) {
		t.Error("VerifyDoCheckClient accepted a tampered payload")
	}

	plain2, _, err := BuildV3SendInfo(serverMAC, clientMAC, rand.New(rand.NewSource(2)))
	if err != nil {
		t.Fatalf("second BuildV3SendInfo returned error: %v", err)
	}
	if plain == plain2 {
		t.Error("two C-branch payloads with different random sources are identical")
	}
}

func TestBuildMagicSendInfo(t *testing.T) {
	mac := []byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	plain, words, err := BuildMagicSendInfo(mac)
	if err != nil {
		t.Fatalf("BuildMagicSendInfo returned error: %v", err)
	}
	if len(words) != magicWordCount {
		t.Fatalf("words = %d, want %d", len(words), magicWordCount)
	}
	const prefix = "SendInfo.gch?info=12|"
	if !strings.HasPrefix(plain, prefix) {
		t.Fatalf("payload does not start with %q", prefix)
	}
	if len(strings.TrimPrefix(plain, prefix)) != magicWordCount*4 {
		t.Fatalf("magic body is not %d bytes", magicWordCount*4)
	}
	for i, b := range mac {
		if got := byte(powMod(words[i], magicDecodeExp, magicDecodeMod) & 0xFF); got != b {
			t.Errorf("magic word %d decodes to 0x%02X, want 0x%02X", i, got, b)
		}
	}
	for i, want := range magicTail {
		if words[6+i] != want {
			t.Errorf("magic tail word %d = %d, want %d", i, words[6+i], want)
		}
	}
	if _, _, err := BuildMagicSendInfo(mac[:5]); err == nil {
		t.Error("BuildMagicSendInfo accepted a short MAC")
	}
}

func TestEncryptDecryptAES(t *testing.T) {
	block, err := GenerateAesKey(BranchC, 41)
	if err != nil {
		t.Fatalf("GenerateAesKey: %v", err)
	}
	for _, size := range []int{1, 15, 16, 17, 32} {
		plain := bytes.Repeat([]byte{byte(0xA0 + size)}, size)
		ciphertext, err := EncryptAES(block, plain)
		if err != nil {
			t.Fatalf("EncryptAES(%d): %v", size, err)
		}
		if len(ciphertext)%aes.BlockSize != 0 {
			t.Errorf("ciphertext length %d is not a multiple of %d", len(ciphertext), aes.BlockSize)
		}
		got, err := DecryptAES(block, ciphertext)
		if err != nil {
			t.Fatalf("DecryptAES(%d): %v", size, err)
		}
		if !bytes.Equal(got, plain) {
			t.Errorf("round trip failed for size %d", size)
		}
	}
	if _, err := DecryptAES(block, []byte{1, 2, 3}); err == nil {
		t.Error("DecryptAES accepted a non-block-sized ciphertext")
	}
}

func TestParseMac(t *testing.T) {
	want := []byte{0x30, 0xF6, 0xEF, 0xFB, 0x08, 0x29}
	for _, input := range []string{"30:F6:EF:FB:08:29", "30-f6-ef-fb-08-29", "30F6EFFB0829"} {
		got, err := ParseMac(input)
		if err != nil {
			t.Errorf("ParseMac(%q): %v", input, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("ParseMac(%q) = %x, want %x", input, got, want)
		}
	}
	for _, input := range []string{"", "30:F6:EF:FB:08", "30:F6:EF:FB:08:2G"} {
		if _, err := ParseMac(input); err == nil {
			t.Errorf("ParseMac(%q) did not return an error", input)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
