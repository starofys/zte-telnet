package pwn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"regexp"
	"strconv"
	"strings"
)

const (
	BranchA = "A"
	BranchB = "B"
	BranchC = "C"
)

// ErrUnsupportedMBranch is returned when the device selects the M (mipsrand=)
// branch. The M branch is intentionally not implemented in this tool.
var ErrUnsupportedMBranch = errors.New("M (mipsrand=) branch is not supported")

// KEY_POOL keeps its original name from this repository. It contains the
// kgA pool used by the C branch.
var KEY_POOL = []byte{
	0x9c, 0x33, 0x75, 0xd1, 0x1c, 0x42, 0x45, 0x37, 0x18, 0x48,
	0x91, 0x73, 0x17, 0x45, 0x79, 0x44, 0x43, 0xd7, 0xd5, 0x73,
	0x33, 0x54, 0x76, 0xd2, 0xc5, 0xf1, 0x2c, 0x4f, 0x7a, 0xba,
	0x61, 0xd9, 0x5c, 0x69, 0xdf, 0x8c, 0xd2, 0x1c, 0xde, 0x3b,
	0x35, 0x2d, 0x2f, 0xe1, 0xde, 0x4c, 0x77, 0xf5, 0x1a, 0x65,
	0xd1, 0xfe, 0x18, 0x43, 0x8e, 0xa7, 0x42, 0x08, 0x04, 0x78,
	0xd5, 0xe4, 0xf3, 0x34, 0xa4, 0xd3, 0xf2, 0x36, 0x47, 0x6d,
	0x86, 0x9d, 0x42, 0x65, 0x13, 0x42, 0xdc, 0x42, 0x99, 0x48,
	0xdc, 0x67, 0x9f, 0x9e, 0xdc, 0x46, 0x37, 0x5f, 0x84, 0x9f,
	0x6f, 0x76, 0xce, 0x79, 0x4f, 0x49,
}

var keyPoolHex = map[string]string{
	"init": "7b56b0f7da0e6852c819f32b849079e562f8ead2649387df73d7fbccaafe7543" +
		"1c29df4c522c6e7b453d1ff1debc27858a4591be3813de673208541175f4d3b4" +
		"a4b312866723994c617fb1d230df47f17693a38c95d359bf878ef3b3e4764988",
	"ksB": "8c2365d1fc324537112871630720691473e7d453132436c2b5e1fccf8a9a4189" +
		"3c49cf5c728c9eeb750d3fd1fecc57657a35213e68537e970248747195345384" +
		"b4c3e2d6273de65d729cbc3d03fd76c19c25a89247e4180f243f4f67ec97f499",
}

var keyPools = map[string][]byte{}

var keyPoolByBranch = map[string]string{
	BranchA: "init",
	BranchB: "ksB",
	BranchC: "kgA",
}

func init() {
	for name, value := range keyPoolHex {
		raw, err := hex.DecodeString(value)
		if err != nil {
			panic(fmt.Sprintf("invalid built-in key pool %s: %v", name, err))
		}
		keyPools[name] = raw
	}
	keyPools["kgA"] = KEY_POOL
}

const (
	// C-branch SendInfo header encoding: y = x^103 mod 30049.
	// 30049 = 151 * 199 and 103 * 5767 == 1 (mod phi(30049)), so the
	// device-side decoder uses exponent 5767 and modulus 30049.
	cBranchExp        = 103
	cBranchMod        = 30049
	headerDecodeExp   = 0x1687 // 5767
	headerDecodeMod   = 0x7561 // 30049
	magicDecodeExp    = 1271
	magicDecodeMod    = 2537
	aesKeyLong        = 24
	maxSeed           = 71
	magicWordCount    = 12
	v3WordCount       = 34
	headerWordCount   = 4
	v3DataBlockLength = 6
)

var (
	macConstA = []byte{0x00, 0xFF, 0x72, 0x46, 0x34, 0x21}
	macConstB = []byte{0x00, 0xFF, 0x72, 0x46, 0x34, 0x11}
	magicTail = []int{0x7c4, 0x6ca, 0x495, 0x84e, 0x1cd, 0x827}
)

func powMod(base, exp, mod int) int {
	if mod <= 1 {
		return 0
	}
	result := 1 % mod
	base %= mod
	if base < 0 {
		base += mod
	}
	for exp > 0 {
		if exp&1 == 1 {
			result = (result * base) % mod
		}
		base = (base * base) % mod
		exp >>= 1
	}
	return result
}

func gcd(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 0 {
		a = -a
	}
	return a
}

func modInverse(a, m int) int {
	oldR, r := a%m, m
	oldS, s := 1, 0
	for r != 0 {
		q := oldR / r
		oldR, r = r, oldR-q*r
		oldS, s = s, oldS-q*s
	}
	d := oldS % m
	if d < 0 {
		d += m
	}
	return d
}

var reAtoi = regexp.MustCompile(`\s*(-?\d+)`)

func atoiDec(s []byte) int {
	m := reAtoi.FindSubmatch(s)
	if m == nil {
		return 0
	}
	v, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return 0
	}
	return v
}

// smodArm mirrors the sign-preserving modulo used by the ZTE response parser.
func smodArm(x, m int) int {
	r := x % m
	if r < 0 {
		r = -r
	}
	if x < 0 {
		return -r
	}
	return r
}

// CalcSeed derives the 0..59 key-pool seed from the client nonce and the
// leading integer of the branch token value.
func CalcSeed(rand60 int, field []byte) int {
	t := (rand60 * 0x1000193) % 64
	v := smodArm(t^atoiDec(field), 60)
	if v < 0 {
		v %= 60
		if v < 0 {
			v += 60
		}
	}
	return v
}

// DetectBranch identifies the protocol branch selected by the SendSq response.
func DetectBranch(body []byte) (string, error) {
	switch {
	case bytes.Contains(body, []byte("re_rand=")):
		return BranchC, nil
	case bytes.Contains(body, []byte("newrand=")):
		return BranchB, nil
	case bytes.Contains(body, []byte("mipsrand=")):
		return "", ErrUnsupportedMBranch
	default:
		return BranchA, nil
	}
}

// ParseReRandResponse parses a C-branch `re_rand=<rand>&<...>&<mac>` response.
// The third segment starts with the six raw device MAC bytes.
func ParseReRandResponse(body []byte, rand60 int) (int, []byte, error) {
	idx := bytes.Index(body, []byte("re_rand="))
	if idx < 0 {
		return 0, nil, errors.New("response does not contain re_rand=")
	}
	value := body[idx+len("re_rand="):]
	items := bytes.SplitN(value, []byte("&"), 3)
	if len(items) < 3 {
		return 0, nil, errors.New("re_rand response has fewer than 3 segments")
	}
	if len(items[2]) < 6 {
		return 0, nil, errors.New("re_rand response did not contain a 6-byte device MAC")
	}
	serverMAC := append([]byte(nil), items[2][:6]...)
	return CalcSeed(rand60, value), serverMAC, nil
}

// ParseNewRandResponse parses a B-branch `newrand=<rand>...` response.
func ParseNewRandResponse(body []byte, rand60 int) (int, error) {
	idx := bytes.Index(body, []byte("newrand="))
	if idx < 0 {
		return 0, errors.New("response does not contain newrand=")
	}
	return CalcSeed(rand60, body[idx+len("newrand="):]), nil
}

func deriveKey(poolName string, seed, n int) ([]byte, error) {
	if seed < 0 {
		return nil, fmt.Errorf("%s: seed=%d is negative", poolName, seed)
	}
	if seed > maxSeed {
		return nil, fmt.Errorf("%s: seed=%d exceeds the maximum of %d", poolName, seed, maxSeed)
	}
	pool := keyPools[poolName]
	if pool == nil {
		return nil, fmt.Errorf("unknown key pool %q", poolName)
	}
	if seed+n > len(pool) {
		return nil, fmt.Errorf("%s: seed+n=%d exceeds pool length %d", poolName, seed+n, len(pool))
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = pool[seed+i] ^ 0xA5
	}
	return out, nil
}

// GenerateAesKey builds the 24-byte AES-192 ECB block for the selected branch
// and seed. The key bytes are pool[seed:seed+24] XOR 0xA5.
func GenerateAesKey(branch string, seed int) (cipher.Block, error) {
	poolName, ok := keyPoolByBranch[branch]
	if !ok {
		return nil, fmt.Errorf("unknown branch %q", branch)
	}
	key, err := deriveKey(poolName, seed, aesKeyLong)
	if err != nil {
		return nil, err
	}
	return aes.NewCipher(key)
}

type rsaKey struct {
	P, Q, N, Phi, E, D int
}

func isPrime(n int) bool {
	if n < 2 {
		return false
	}
	for i := 2; i*i <= n; i++ {
		if n%i == 0 {
			return false
		}
	}
	return true
}

func rsaGen(rnd *rand.Rand, siMod int) (rsaKey, error) {
	capVal := siMod - 1
	lo, hi := 60, 159
	if lo*lo > capVal {
		lo = 17
		hi = int(math.Sqrt(float64(capVal)))
	}
	for hi > lo && hi*hi > capVal {
		hi--
	}

	primes := make([]int, 0, hi-lo+1)
	for n := lo; n <= hi; n++ {
		if isPrime(n) {
			primes = append(primes, n)
		}
	}
	if len(primes) < 2 {
		return rsaKey{}, fmt.Errorf("rsaGen: not enough primes in [%d,%d]", lo, hi)
	}

	var p, q, n int
	for {
		p = primes[rnd.Intn(len(primes))]
		q = primes[rnd.Intn(len(primes))]
		if p == q {
			continue
		}
		n = p * q
		if 255 < n && n <= capVal && gcd(n, siMod) == 1 {
			break
		}
	}

	phi := (p - 1) * (q - 1)
	cand := make([]int, 0, 100)
	for e := phi - 1; e > 1 && len(cand) < 100; e-- {
		if gcd(e, phi) == 1 {
			cand = append(cand, e)
		}
	}
	if len(cand) == 0 {
		return rsaKey{}, errors.New("rsaGen: no valid public exponent candidate")
	}
	E := cand[rnd.Intn(len(cand))]
	return rsaKey{P: p, Q: q, N: n, Phi: phi, E: E, D: modInverse(E, phi)}, nil
}

// BuildPayloadString encodes payload words as little-endian uint32 values and
// prefixes the result with the SendInfo.gch request line.
func BuildPayloadString(payloadArr []int) string {
	payloadBytes := make([]byte, len(payloadArr)*4)
	for i, val := range payloadArr {
		binary.LittleEndian.PutUint32(payloadBytes[i*4:(i+1)*4], uint32(val))
	}
	return fmt.Sprintf("SendInfo.gch?info=%d|%s", len(payloadArr), string(payloadBytes))
}

// BuildMagicSendInfo builds the B-branch SendInfo payload: six magic-encoded
// MAC words followed by six fixed tail words, for 12 words (48 bytes) total.
func BuildMagicSendInfo(mac6 []byte) (string, []int, error) {
	if len(mac6) < 6 {
		return "", nil, errors.New("magic payload requires a 6-byte MAC address")
	}
	words := make([]int, 0, magicWordCount)
	for _, b := range mac6[:6] {
		w := magicTbl[b]
		if w < 0 {
			return "", nil, fmt.Errorf("byte 0x%02X has no preimage in the magic table", b)
		}
		words = append(words, w)
	}
	words = append(words, magicTail...)
	return BuildPayloadString(words), words, nil
}

// BuildV3SendInfo builds the C-branch 34-word SendInfo payload using a fresh
// per-session RSA key. The four header words encode [0, D, 0, N] with exponent
// 103 modulo 30049; the remaining 30 words encode the device MAC, client MAC,
// two fixed constant blocks, and six random bytes with the public key (E, N).
func BuildV3SendInfo(serverMAC, clientMAC []byte, rnd *rand.Rand) (string, []int, error) {
	if len(serverMAC) < 6 {
		return "", nil, errors.New("C-branch payload requires a 6-byte device MAC")
	}
	if len(clientMAC) < 6 {
		return "", nil, errors.New("C-branch payload requires a 6-byte client MAC")
	}
	if rnd == nil {
		return "", nil, errors.New("C-branch payload requires a random source")
	}
	rsa, err := rsaGen(rnd, cBranchMod)
	if err != nil {
		return "", nil, err
	}

	words := make([]int, 0, v3WordCount)
	for _, x := range []int{0, rsa.D, 0, rsa.N} {
		words = append(words, powMod(x, cBranchExp, cBranchMod))
	}

	data := make([]byte, 0, 30)
	data = append(data, serverMAC[:6]...)
	data = append(data, clientMAC[:6]...)
	data = append(data, macConstA...)
	data = append(data, macConstB...)
	randomBlock := make([]byte, 6)
	for i := range randomBlock {
		randomBlock[i] = byte(rnd.Intn(256))
	}
	data = append(data, randomBlock...)
	if len(words)+len(data) != v3WordCount {
		return "", nil, fmt.Errorf("internal error: C-branch payload has %d words, want %d", len(words)+len(data), v3WordCount)
	}
	for _, b := range data {
		words = append(words, powMod(int(b), rsa.E, rsa.N))
	}
	return BuildPayloadString(words), words, nil
}

func magicTable() []int {
	table := make([]int, 256)
	for i := range table {
		table[i] = -1
	}
	for v := 0; v < magicDecodeMod; v++ {
		d := powMod(v, magicDecodeExp, magicDecodeMod) & 0xFF
		if table[d] == -1 {
			table[d] = v
		}
	}
	return table
}

var magicTbl = magicTable()

// VerifyMagicSendInfo checks a B-branch 12-word magic payload against a
// 6-byte MAC address using the device-side exponent 1271 modulo 2537.
func VerifyMagicSendInfo(words []int, mac6 []byte) bool {
	if len(words) != magicWordCount || len(mac6) < 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if byte(powMod(words[i], magicDecodeExp, magicDecodeMod)&0xFF) != mac6[i] {
			return false
		}
	}
	for i, want := range magicTail {
		if words[6+i] != want {
			return false
		}
	}
	return true
}

// VerifyDoCheckClient is a faithful implementation of the device-side
// do_check_client logic reconstructed from the httpd VM bytecode.
func VerifyDoCheckClient(clientData []int, remoteMacAddress []byte, calculatedIdx int, localMacAddress []byte) bool {
	if len(clientData) < headerWordCount+v3DataBlockLength {
		fmt.Printf("Warning: client_data has fewer than %d words\n", headerWordCount+v3DataBlockLength)
		return false
	}
	processedWord0 := powMod(clientData[0], headerDecodeExp, headerDecodeMod)
	processedWord1 := powMod(clientData[1], headerDecodeExp, headerDecodeMod)
	processedWord2 := powMod(clientData[2], headerDecodeExp, headerDecodeMod)
	processedWord3 := powMod(clientData[3], headerDecodeExp, headerDecodeMod)

	derivedExponent := (processedWord0 * calculatedIdx) + processedWord1
	derivedModulus := (processedWord2 * calculatedIdx) + processedWord3
	if derivedExponent <= 0 || derivedModulus <= 1 {
		fmt.Printf("invalid derived key: exponent=%d modulus=%d\n", derivedExponent, derivedModulus)
		return false
	}

	clientData = clientData[headerWordCount:]
	remainingWordLen := len(clientData)
	if remainingWordLen < 6 {
		fmt.Printf("Warning: remaining client_data words are less than 6\n")
		return false
	}
	workBuffer := make([]byte, remainingWordLen)

	for i := 0; i < 6; i++ {
		workBuffer[i] = byte(powMod(clientData[i], derivedExponent, derivedModulus) & 0xFF)
	}

	calculatedLocalMac := workBuffer[:6]
	if !bytes.Equal(calculatedLocalMac, localMacAddress) {
		fmt.Printf("local MAC mismatch %x != %x\n", calculatedLocalMac, localMacAddress)
		return false
	}

	for i := 6; i < remainingWordLen; i++ {
		workBuffer[i] = byte(powMod(clientData[i], derivedExponent, derivedModulus) & 0xFF)

		if (i+1)%6 == 0 {
			calculatedRemoteMac := workBuffer[i-5 : i+1]
			if bytes.Equal(calculatedRemoteMac, remoteMacAddress) {
				return true
			}
		}
	}

	return false
}

// ParseMac parses a 6-byte MAC address in colon-, dash-, or plain-hex form.
func ParseMac(inputStr string) ([]byte, error) {
	cleaned := strings.NewReplacer(":", "", "-", "").Replace(inputStr)
	if len(cleaned) != 12 {
		return nil, fmt.Errorf("invalid mac: %s", inputStr)
	}
	rawBytes, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid mac: %s", inputStr)
	}
	return rawBytes, nil
}

// EncryptAES encrypts data in AES-ECB mode with zero padding. A full block of
// zero padding is appended when the plaintext length is already block-aligned.
func EncryptAES(block cipher.Block, data []byte) ([]byte, error) {
	blockSize := block.BlockSize()
	paddingLen := blockSize - (len(data) % blockSize)
	padded := make([]byte, len(data)+paddingLen)
	copy(padded, data)

	ciphertext := make([]byte, len(padded))
	for i := 0; i < len(padded); i += blockSize {
		block.Encrypt(ciphertext[i:i+blockSize], padded[i:i+blockSize])
	}
	return ciphertext, nil
}

// DecryptAES decrypts AES-ECB data and trims trailing zero padding. The
// ciphertext length must be a multiple of the block size.
func DecryptAES(block cipher.Block, data []byte) ([]byte, error) {
	blockSize := block.BlockSize()
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("ciphertext length %d is not a multiple of %d", len(data), blockSize)
	}

	plaintext := make([]byte, len(data))
	for i := 0; i < len(data); i += blockSize {
		block.Decrypt(plaintext[i:i+blockSize], data[i:i+blockSize])
	}
	return bytes.TrimRight(plaintext, "\x00"), nil
}
