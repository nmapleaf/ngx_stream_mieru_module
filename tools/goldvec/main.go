// goldvec 生成 mieru v3.36 协议黄金测试向量，输出为 C 源文件（static const 数组）。
//
// 用法：
//
//	goldvec key <out.c>      hashedPassword / timeSalt / PBKDF2 派生 key 向量
//	goldvec cipher <out.c>   XChaCha20-Poly1305 显式/隐式 nonce 与 user hint 向量
//	goldvec segment <out.c>  metadata 与 low-entropy body 向量
//	goldvec stream <out.c>   真实 StreamUnderlay client→server 线序
//	goldvec stream-check <wire.bin>  用真实 Go client 校验 C 反向线序
//	goldvec packet <out.c>   UDP 真实捕获与合成角落矩阵
//	goldvec packet-check <packets.bin>  用真实 Go server 校验 C UDP 编码
//
// 权威来源约定：
//   - 优先使用 mieru 导出 API：cipher.HashPassword、cipher.BlockCipherFromPassword、
//     cipher.CheckUserFromHint 及 BlockCipher 接口方法集。
//   - saltFromTime / increaseNonce / userHint 是上游未导出的协议细节，按
//     docs/superpowers/plans/2026-08-23-ngx-stream-mieru-module.md 的"关键协议事实"
//     表逐字复现，并在生成时用上述导出 API 交叉自检，不一致则退出非 0。
//   - 固定 key 的 AEAD 构造与 PBKDF2 直接调用 golang.org/x/crypto
//     （chacha20poly1305.NewX / pbkdf2.Key）：与上游 pkg/cipher 内部调用逐字相同
//     （上游 newXChaCha20Poly1305BlockCipher / pbkdf2Gen.NewKey 未导出，
//     mieru 没有按 key 构造 cipher 的导出 API）。
//
// 向量时间无关：key 向量使用固定 unixTime；cipher 向量使用固定 key 与固定
// nonce，不经过 BlockCipherFromPassword 的时间盐路径。自检只在生成时验证
// 算法等价性，不影响输出字节；同一版本上游代码重新生成本工具输出必须
// 逐字节一致。上述固定输入约定仅限 key/cipher；stream/packet 的真实捕获
// 记录 unix_sec 和随机输入，重生成会变化，详见各向量头部说明。
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

// fixedUnixTime 是 key 向量的固定时间输入。1756000000 % 120 == 40，
// Round(2min) 向下取整到 1755999960。
const fixedUnixTime int64 = 1756000000

// users 是 key 向量的 3 组固定用户名/密码。第 3 组含 UTF-8 多字节字符，
// 用于钉住 HashPassword 的字节级编码行为。
var users = []struct {
	name     string
	password string
}{
	{"alice", "correct horse battery staple"},
	{"bob", "password"},
	{"miaomiao", "密码🐱"},
}

// boundaryTimes 钉住 Go time.Round(2min) 的边界语义（就近取整、半程进上，
// 不是 floor）：覆盖 %120 == 0 / == 60（半程）/ > 60 / < 60 四种情形。
// 后三者 Round 后同为 1756000080，展示不同 unixTime 落入同一时间窗。
var boundaryTimes = []int64{1755999960, 1756000020, 1756000060, 1756000110}

// implicitFirstNonce 的末 3 字节 00 ff ff 使 5 段内触发跨两字节的大端进位：
// 第 1 段用 ...14 00 ff ff，第 2 段进位为 ...14 01 00 00。
var implicitFirstNonce = func() []byte {
	n := make([]byte, cipher.DefaultNonceSize)
	for i := 0; i <= 20; i++ {
		n[i] = byte(i)
	}
	n[21], n[22], n[23] = 0x00, 0xff, 0xff
	return n
}()

// implicitPts 是 implicit nonce 序列 5 段的固定明文（含空明文边界情形）。
// cipher 自检用 BlockCipherFromPassword 对同一份明文加密做交叉验证。
var implicitPts = [][]byte{
	[]byte("mieru"),
	pattern(32),
	{},
	pattern(255),
	pattern(64),
}

// hintUsers 是 user hint 向量的两组用户名：常规短名与 MaxUserNameLen(64)
// 边界长名。
var hintUsers = []string{
	"alice",
	"goldvec-user-boundary-" + strings.Repeat("x", 64-len("goldvec-user-boundary-")),
}

// pattern 生成确定性伪随机外观的固定明文：b[i] = byte(i)。
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// ---------------------------------------------------------------------------
// 复现上游未导出的协议算法（按"关键协议事实"表逐字对齐，自检兜底）
// ---------------------------------------------------------------------------

// saltFromTime 复现上游 pkg/cipher/keygen.go 的同名未导出函数：
// rounded = t.Round(2min)；输出 {rounded-2m, rounded, rounded+2m} 三个盐，
// 每个盐 = SHA256(bigendian_uint64(unix 秒))。
func saltFromTime(t time.Time) [][]byte {
	rounded := t.Round(cipher.KeyRefreshInterval)
	times := []time.Time{
		rounded.Add(-cipher.KeyRefreshInterval),
		rounded,
		rounded.Add(cipher.KeyRefreshInterval),
	}
	b := make([]byte, 8)
	var salts [][]byte
	for _, tt := range times {
		binary.BigEndian.PutUint64(b, uint64(tt.Unix()))
		sha := sha256.Sum256(b)
		salts = append(salts, sha[:])
	}
	return salts
}

// deriveKey 复现上游 pbkdf2Gen.NewKey：PBKDF2-HMAC-SHA256，iter=64，keylen=32。
func deriveKey(hashedPassword, salt []byte) []byte {
	return pbkdf2.Key(hashedPassword, salt, cipher.KeyIter, cipher.DefaultKeyLen, sha256.New)
}

// incrementNonce 复现上游 cipher.go increaseNonce：从末字节向前大端 +1。
func incrementNonce(nonce []byte) {
	for i := len(nonce) - 1; i >= 0; i-- {
		nonce[i]++
		if nonce[i] != 0 {
			break
		}
	}
}

// userHint 复现上游 cipher.go addUserHintToNonce / CheckUserFromHint 的
// hint 计算：hint = SHA256(username || noncePrefix[0:16])[:4]。
func userHint(username string, noncePrefix []byte) []byte {
	input := append([]byte(username), noncePrefix[:cipher.NoncePrefixLenForUserHint]...)
	sum := sha256.Sum256(input)
	return sum[:cipher.NonceSuffixLenForUserHint]
}

// xseal 用固定 key 构造 XChaCha20-Poly1305 并加密（等价上游
// newXChaCha20Poly1305BlockCipher + aead.Seal）。
func xseal(key, nonce, plaintext []byte) []byte {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		log.Fatalf("chacha20poly1305.NewX: %v", err)
	}
	return aead.Seal(nil, nonce, plaintext, nil)
}

// ---------------------------------------------------------------------------
// 数据结构
// ---------------------------------------------------------------------------

type keyVectorEntry struct {
	user, password string
	hashed         []byte   // 32
	keys           [][]byte // [3][32]
}

type timeSaltEntry struct {
	unix, rounded int64
	salts         [][]byte // [3][32]
}

type aeadVectorEntry struct {
	nonce      []byte // 24
	plaintext  []byte
	ciphertext []byte
}

// computeKeyEntries 计算固定时间下的 key 向量与主时间盐向量。
func computeKeyEntries() ([]keyVectorEntry, timeSaltEntry) {
	t := time.Unix(fixedUnixTime, 0)
	rounded := t.Round(cipher.KeyRefreshInterval)
	salts := saltFromTime(t)
	entries := make([]keyVectorEntry, 0, len(users))
	for _, u := range users {
		hashed := cipher.HashPassword([]byte(u.password), []byte(u.name))
		if len(hashed) != 32 {
			log.Fatalf("HashPassword length = %d, want 32", len(hashed))
		}
		keys := make([][]byte, len(salts))
		for i, salt := range salts {
			keys[i] = deriveKey(hashed, salt)
		}
		entries = append(entries, keyVectorEntry{u.name, u.password, hashed, keys})
	}
	return entries, timeSaltEntry{fixedUnixTime, rounded.Unix(), salts}
}

// ---------------------------------------------------------------------------
// 自检：用 mieru 导出 API 交叉验证复现算法，不一致返回 error（main 退出非 0）
// ---------------------------------------------------------------------------

// withRetry 最多执行 f 两次。BlockCipherFromPassword 内部用 time.Now() 取
// 时间窗，与本工具的 time.Now() 之间理论上可能跨 Round(2min) 边界；
// 重试一次吸收该窗口抖动。正常路径第一次即通过。
func withRetry(what string, f func() error) error {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if err = f(); err == nil {
			return nil
		}
		log.Printf("self-check %s: attempt %d failed: %v", what, attempt, err)
	}
	return fmt.Errorf("self-check %s: %w", what, err)
}

// liveKeys 推导"当前时间"3 个时间窗的 key（仅供自检与 API 行为对齐，
// 与输出向量无关）。API 实际使用的 key 必为其中之一（正常是中间窗）。
func liveKeys(hashedPassword []byte, now time.Time) [][]byte {
	salts := saltFromTime(now)
	keys := make([][]byte, len(salts))
	for i, salt := range salts {
		keys[i] = deriveKey(hashedPassword, salt)
	}
	return keys
}

// matchWindowKey 返回 keys 中与导出 API cipher 行为一致的下标，无匹配返回 -1。
func matchWindowKey(block cipher.BlockCipher, keys [][]byte) (int, error) {
	nonce := bytes.Repeat([]byte{0x5a}, cipher.DefaultNonceSize)
	pt := []byte("goldvec key pipeline self-check")
	dst := make([]byte, 0, len(pt)+cipher.DefaultOverhead)
	if err := block.EncryptWithNonce(dst, nonce, pt); err != nil {
		return -1, fmt.Errorf("EncryptWithNonce: %w", err)
	}
	apiCT := dst[:len(pt)+cipher.DefaultOverhead]
	for i, k := range keys {
		if bytes.Equal(xseal(k, nonce, pt), apiCT) {
			return i, nil
		}
	}
	return -1, nil
}

// selfCheckKeyPipeline 验证复现算法链 HashPassword → saltFromTime → PBKDF2
// 与导出 API BlockCipherFromPassword（stateless）的加密行为逐字节一致。
func selfCheckKeyPipeline() error {
	for _, u := range users {
		u := u
		hashed := cipher.HashPassword([]byte(u.password), []byte(u.name))
		err := withRetry("key pipeline "+u.name, func() error {
			keys := liveKeys(hashed, time.Now())
			block, err := cipher.BlockCipherFromPassword(hashed, true)
			if err != nil {
				return fmt.Errorf("BlockCipherFromPassword: %w", err)
			}
			match, err := matchWindowKey(block, keys)
			if err != nil {
				return err
			}
			if match < 0 {
				return fmt.Errorf("3 个时间窗 key 均与 API 输出不一致")
			}
			log.Printf("self-check key pipeline: user %q OK (matched time window %d)", u.name, match)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// selfCheckCipher 验证复现算法（implicit nonce 大端 +1 序列、解密侧推进、
// user hint 计算）与导出 API BlockCipherFromPassword（非 stateless）的行为
// 逐字节一致。
func selfCheckCipher() error {
	for _, u := range users {
		u := u
		hashed := cipher.HashPassword([]byte(u.password), []byte(u.name))
		err := withRetry("cipher "+u.name, func() error {
			keys := liveKeys(hashed, time.Now())

			// 1. 导出 API 以 implicit nonce 模式连续加密 5 段同明文。
			enc, err := cipher.BlockCipherFromPassword(hashed, false)
			if err != nil {
				return fmt.Errorf("BlockCipherFromPassword: %w", err)
			}
			if enc.IsStateless() {
				return fmt.Errorf("BlockCipherFromPassword(_, false) 应启用 implicit nonce（stateful）")
			}
			outs := make([][]byte, len(implicitPts))
			for j, pt := range implicitPts {
				want := len(pt) + cipher.DefaultOverhead
				if j == 0 {
					want += cipher.DefaultNonceSize // 首段线序携带 nonce
				}
				buf := make([]byte, want)
				if err := enc.Encrypt(buf[:0], pt); err != nil {
					return fmt.Errorf("Encrypt segment %d: %w", j, err)
				}
				outs[j] = append([]byte(nil), buf[:want]...)
			}
			nonce0 := outs[0][:cipher.DefaultNonceSize]

			// 2. 定位 API 实际使用的时间窗 key，同时验证首段密文。
			match := -1
			for i, k := range keys {
				if bytes.Equal(xseal(k, nonce0, implicitPts[0]), outs[0][cipher.DefaultNonceSize:]) {
					match = i
					break
				}
			}
			if match < 0 {
				return fmt.Errorf("首段密文与 3 个时间窗 key 均不一致")
			}

			// 3. implicit nonce 大端 +1：复现算法逐段对比 API 输出。
			aead, err := chacha20poly1305.NewX(keys[match])
			if err != nil {
				return err
			}
			nonce := append([]byte(nil), nonce0...)
			for j := 1; j < len(implicitPts); j++ {
				incrementNonce(nonce)
				if got := aead.Seal(nil, nonce, implicitPts[j], nil); !bytes.Equal(got, outs[j]) {
					return fmt.Errorf("implicit nonce 第 %d 段与 API 输出不一致", j)
				}
			}

			// 4. 解密侧：新的 stateful cipher 依次解密 5 段必须还原明文。
			dec, err := cipher.BlockCipherFromPassword(hashed, false)
			if err != nil {
				return fmt.Errorf("BlockCipherFromPassword: %w", err)
			}
			for j, pt := range implicitPts {
				got, err := dec.Decrypt(outs[j])
				if err != nil {
					return fmt.Errorf("Decrypt segment %d: %w", j, err)
				}
				if !bytes.Equal(got, pt) {
					return fmt.Errorf("Decrypt segment %d 明文不一致", j)
				}
			}

			// 5. user hint：API 行为 vs 复现算法；并验证 hint 后的 nonce
			// 就是 AEAD seal 实际使用的 nonce。
			for _, hintUser := range hintUsers {
				h, err := cipher.BlockCipherFromPassword(hashed, false)
				if err != nil {
					return fmt.Errorf("BlockCipherFromPassword: %w", err)
				}
				h.SetBlockContext(cipher.BlockContext{UserName: hintUser})
				pt := []byte("goldvec user hint self-check")
				buf := make([]byte, len(pt)+cipher.DefaultNonceSize+cipher.DefaultOverhead)
				if err := h.Encrypt(buf[:0], pt); err != nil {
					return fmt.Errorf("Encrypt with hint: %w", err)
				}
				out := buf[:len(pt)+cipher.DefaultNonceSize+cipher.DefaultOverhead]
				hintedNonce := out[:cipher.DefaultNonceSize]
				if !cipher.CheckUserFromHint([]byte(hintUser), hintedNonce) {
					return fmt.Errorf("CheckUserFromHint(%q) 未命中 API 输出的 nonce", hintUser)
				}
				if cipher.CheckUserFromHint([]byte("goldvec-no-such-user"), hintedNonce) {
					return fmt.Errorf("CheckUserFromHint 对错误用户名出现假阳性")
				}
				want := userHint(hintUser, hintedNonce[:cipher.NoncePrefixLenForUserHint])
				if !bytes.Equal(hintedNonce[len(hintedNonce)-cipher.NonceSuffixLenForUserHint:], want) {
					return fmt.Errorf("复现 userHint 与 API 输出 nonce 的末 4 字节不一致")
				}
				openAEAD, err := chacha20poly1305.NewX(keys[match])
				if err != nil {
					return err
				}
				gotPt, err := openAEAD.Open(nil, hintedNonce, out[cipher.DefaultNonceSize:], nil)
				if err != nil || !bytes.Equal(gotPt, pt) {
					return fmt.Errorf("用 hint 后 nonce 解密失败：hint nonce 未参与 seal？err=%v", err)
				}
			}
			log.Printf("self-check cipher: user %q OK (matched time window %d, %d segments, %d hint cases)",
				u.name, match, len(implicitPts), len(hintUsers))
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// C 源文件输出
// ---------------------------------------------------------------------------

type cWriter struct {
	w *bufio.Writer
}

func (c *cWriter) printf(format string, args ...interface{}) {
	if _, err := fmt.Fprintf(c.w, format, args...); err != nil {
		log.Fatalf("write: %v", err)
	}
}

// hexBlock 输出 { 0xNN, ... } 初始化列表，每行 12 字节，indent 为缩进。
func (c *cWriter) hexBlock(b []byte, indent string) {
	c.printf("{")
	for i, v := range b {
		if i%12 == 0 {
			c.printf("\n%s    ", indent)
		}
		c.printf("0x%02x, ", v)
	}
	c.printf("\n%s}", indent)
}

// cString 输出 C 字符串字面量。纯可见 ASCII（无引号/反斜杠）直接输出；
// 否则逐字节 "\xNN" 相邻字面量拼接（避免 \x 吞噬后续十六进制字符）。
func cString(s string) string {
	printable := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == '"' || s[i] == '\\' {
			printable = false
			break
		}
	}
	if printable {
		return `"` + s + `"`
	}
	parts := make([]string, len(s))
	for i := 0; i < len(s); i++ {
		parts[i] = fmt.Sprintf(`"\x%02x"`, s[i])
	}
	return strings.Join(parts, " ")
}

func newCWriter(path string) (*cWriter, func()) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatalf("create %s: %v", path, err)
	}
	w := bufio.NewWriter(f)
	return &cWriter{w}, func() {
		if err := w.Flush(); err != nil {
			log.Fatalf("flush %s: %v", path, err)
		}
		if err := f.Close(); err != nil {
			log.Fatalf("close %s: %v", path, err)
		}
		log.Printf("wrote %s", path)
	}
}

const keyHeader = `/*
 * 黄金向量：mieru 密钥派生（hashedPassword / timeSalt / PBKDF2 派生 key）。
 *
 * 本文件由 tools/goldvec 自动生成，请勿手改：
 *     cd tools/goldvec && go run . key ../../tests/vectors/key_vectors.c
 *
 * 时间无关性：所有输入固定（unixTime = 1756000000，固定用户名/密码），
 * 不依赖生成时刻与随机源；同一版本上游重新生成必须逐字节一致。
 *
 * 权威来源：mieru v3.36.0 导出 API cipher.HashPassword，外加按"关键协议事实"
 * 表复现的 saltFromTime（t.Round(2min) 取 {t-2m, t, t+2m}，各为
 * SHA256(bigendian_uint64(unix))）与 PBKDF2-HMAC-SHA256(iter=64, keylen=32)。
 * 生成时已用导出 API cipher.BlockCipherFromPassword 做加密行为自检。
 *
 * 用法：测试源文件直接 #include 本文件（static const）。类型见 vectors.h。
 */
#include "vectors.h"

`

const cipherHeader = `/*
 * 黄金向量：mieru AEAD（XChaCha20-Poly1305 显式/隐式 nonce、user hint）。
 *
 * 本文件由 tools/goldvec 自动生成，请勿手改：
 *     cd tools/goldvec && go run . cipher ../../tests/vectors/cipher_vectors.c
 *
 * 时间无关性：固定 key（取自 key_vectors.c goldvec_key_vectors[0].keys[1]，
 * 即 alice 在中间时间窗的派生 key）+ 固定 nonce，不经过
 * BlockCipherFromPassword 的时间盐路径；同一版本上游重新生成必须逐字节一致。
 *
 * 生成时已用导出 API cipher.BlockCipherFromPassword（非 stateless，即
 * implicit nonce 模式）对同明文加密做交叉自检：implicit nonce 大端 +1 序列、
 * 解密侧推进、user hint（含 hint 后 nonce 参与 seal）均逐字节一致。
 *
 * 用法：测试源文件直接 #include 本文件（static const）。类型见 vectors.h。
 */
#include "vectors.h"

`

func cmdKey(path string) error {
	entries, mainSalt := computeKeyEntries()

	// 自检：复现算法链 vs 导出 API。
	if err := selfCheckKeyPipeline(); err != nil {
		return err
	}

	c, done := newCWriter(path)
	defer done()

	c.printf("%s", keyHeader)

	c.printf("/* 固定时间输入（unix 秒）及其 Round(2min) 结果。 */\n")
	c.printf("static const uint64_t goldvec_key_unix_time = %dULL;\n", mainSalt.unix)
	c.printf("static const uint64_t goldvec_key_unix_time_rounded = %dULL;\n\n", mainSalt.rounded)

	c.printf("/* 3 个时间盐：salts[i] = SHA256(be64(rounded + (i-1)*120))。 */\n")
	c.printf("static const uint8_t goldvec_time_salts[GV_NUM_TIME_SALTS][GV_TIME_SALT_LEN] = {\n")
	for i, salt := range mainSalt.salts {
		c.printf("    /* salts[%d] */ ", i)
		c.hexBlock(salt, "    ")
		c.printf(",\n")
	}
	c.printf("};\n\n")

	c.printf("/* 3 组 用户名/密码 -> hashedPassword -> 3 个派生 key。 */\n")
	c.printf("static const gv_key_vector_t goldvec_key_vectors[%d] = {\n", len(entries))
	for _, e := range entries {
		c.printf("    {\n")
		c.printf("        %s, /* username */\n", cString(e.user))
		c.printf("        %s, /* password */\n", cString(e.password))
		c.printf("        /* hashed_password */ ")
		c.hexBlock(e.hashed, "        ")
		c.printf(",\n        /* keys[3] */ {\n")
		for i, k := range e.keys {
			c.printf("            /* keys[%d] */ ", i)
			c.hexBlock(k, "            ")
			c.printf(",\n")
		}
		c.printf("        },\n    },\n")
	}
	c.printf("};\n\n")

	c.printf(`/* 时间边界向量：钉住 Go time.Round(2min) 语义（就近取整、半程进上，
 * 不是 floor）。覆盖 %%120 == 0 / == 60（半程）/ > 60 / < 60。 */
`)
	c.printf("static const gv_time_salt_vector_t goldvec_time_boundary_vectors[%d] = {\n", len(boundaryTimes))
	for _, ts := range boundaryTimes {
		t := time.Unix(ts, 0)
		rounded := t.Round(cipher.KeyRefreshInterval)
		c.printf("    { %dULL, %dULL, { /* unix_time %% 120 = %d */\n", ts, rounded.Unix(), ts%120)
		for i, salt := range saltFromTime(t) {
			c.printf("        /* salts[%d] */ ", i)
			c.hexBlock(salt, "        ")
			c.printf(",\n")
		}
		c.printf("    } },\n")
	}
	c.printf("};\n\n")

	pbkdf2Const := pbkdf2.Key([]byte("password"), []byte("salt"), cipher.KeyIter, cipher.DefaultKeyLen, sha256.New)
	c.printf(`/* PBKDF2-HMAC-SHA256(password="password", salt="salt", iter=64, dkLen=32)。
 * 回填任务 1 测试常量（tests/test_sha256.c 的 "pbkdf2 iter64"）。 */
`)
	c.printf("static const uint8_t pbkdf2_64_password_salt[32] = ")
	c.hexBlock(pbkdf2Const, "")
	c.printf(";\n")
	return nil
}

func cmdCipher(path string) error {
	entries, _ := computeKeyEntries()
	key := entries[0].keys[1] // alice 中间时间窗派生 key

	// 显式 nonce 加解密对。
	explicitNonces := [][]byte{
		make([]byte, cipher.DefaultNonceSize), // 全 0
		pattern(cipher.DefaultNonceSize),      // 00 01 ... 17
	}
	countdown := make([]byte, cipher.DefaultNonceSize) // ff fe ... e8
	for i := range countdown {
		countdown[i] = 0xff - byte(i)
	}
	explicitNonces = append(explicitNonces, countdown)
	explicitPts := [][]byte{
		{}, // 空明文 -> 仅 tag
		[]byte("hello, mieru!"),
		pattern(300),
	}
	aeadVecs := make([]aeadVectorEntry, 0, len(explicitPts))
	for i, pt := range explicitPts {
		aeadVecs = append(aeadVecs, aeadVectorEntry{
			nonce:      explicitNonces[i],
			plaintext:  pt,
			ciphertext: xseal(key, explicitNonces[i], pt),
		})
	}

	// implicit nonce 序列：首 nonce + 连续大端 +1 的 5 段密文（不含 nonce 前缀）。
	impVecs := make([]aeadVectorEntry, 0, len(implicitPts))
	nonce := append([]byte(nil), implicitFirstNonce...)
	for _, pt := range implicitPts {
		impVecs = append(impVecs, aeadVectorEntry{
			nonce:      append([]byte(nil), nonce...),
			plaintext:  pt,
			ciphertext: xseal(key, nonce, pt),
		})
		incrementNonce(nonce)
	}

	// user hint 替换前/后期望值。
	type hintVec struct {
		user string
		pre  []byte
		post []byte
	}
	firstPre := make([]byte, cipher.DefaultNonceSize) // a0 a1 ... b7
	for i := range firstPre {
		firstPre[i] = 0xa0 + byte(i)
	}
	second := make([]byte, cipher.DefaultNonceSize) // b[i] = 11*i + 7
	for i := range second {
		second[i] = byte(i*11 + 7)
	}
	hintPres := [][]byte{firstPre, second}
	hintVecs := make([]hintVec, 0, len(hintUsers))
	for i, hu := range hintUsers {
		if len(hu) == 0 || len(hu) > 64 {
			log.Fatalf("hint user %q length %d out of range", hu, len(hu))
		}
		pre := hintPres[i]
		post := append([]byte(nil), pre...)
		copy(post[len(post)-cipher.NonceSuffixLenForUserHint:], userHint(hu, pre[:cipher.NoncePrefixLenForUserHint]))
		hintVecs = append(hintVecs, hintVec{hu, pre, post})
	}

	// 自检：导出 API（非 stateless）对同明文加密，与复现算法逐字节对比。
	if err := selfCheckCipher(); err != nil {
		return err
	}

	c, done := newCWriter(path)
	defer done()

	c.printf("%s", cipherHeader)

	c.printf(`/* 固定 key == key_vectors.c 中 goldvec_key_vectors[0].keys[1]
 * （alice 在中间时间窗的派生 key；由同一固定输入派生，天然一致）。 */
`)
	c.printf("static const uint8_t goldvec_cipher_key[GV_KEY_LEN] = ")
	c.hexBlock(key, "")
	c.printf(";\n\n")

	c.printf(`/* 显式 nonce 加解密对：ciphertext = Seal(goldvec_cipher_key, nonce, plaintext)，
 * 不含 nonce 前缀，ciphertext_len = plaintext_len + 16。 */
`)
	for i, v := range aeadVecs {
		if len(v.plaintext) > 0 {
			c.printf("static const uint8_t gv_aead_pt_%d[%d] = ", i, len(v.plaintext))
			c.hexBlock(v.plaintext, "")
			c.printf(";\n")
		}
		c.printf("static const uint8_t gv_aead_ct_%d[%d] = ", i, len(v.ciphertext))
		c.hexBlock(v.ciphertext, "")
		c.printf(";\n")
	}
	c.printf("static const gv_aead_vector_t goldvec_aead_vectors[%d] = {\n", len(aeadVecs))
	for i, v := range aeadVecs {
		c.printf("    {\n        /* nonce */ ")
		c.hexBlock(v.nonce, "        ")
		c.printf(",\n")
		if len(v.plaintext) > 0 {
			c.printf("        gv_aead_pt_%d, %d, /* plaintext */\n", i, len(v.plaintext))
		} else {
			c.printf("        NULL, 0, /* plaintext（空） */\n")
		}
		c.printf("        gv_aead_ct_%d, %d, /* ciphertext */\n", i, len(v.ciphertext))
		c.printf("    },\n")
	}
	c.printf("};\n\n")

	c.printf(`/* implicit nonce 序列（TCP 模式，空用户名 = 无 hint）。
 * 线序：首段 = goldvec_implicit_first_nonce || segments[0].ciphertext；
 * 第 i>=1 段 = segments[i].ciphertext（nonce 由对端大端 +1 推进）。
 * first_nonce 末 3 字节 00 ff ff：第 2 段即触发跨两字节进位（...01 00 00）。 */
`)
	c.printf("static const uint8_t goldvec_implicit_first_nonce[GV_NONCE_LEN] = ")
	c.hexBlock(implicitFirstNonce, "")
	c.printf(";\n")
	for i, v := range impVecs {
		if len(v.plaintext) > 0 {
			c.printf("static const uint8_t gv_imp_pt_%d[%d] = ", i, len(v.plaintext))
			c.hexBlock(v.plaintext, "")
			c.printf(";\n")
		}
		c.printf("static const uint8_t gv_imp_ct_%d[%d] = ", i, len(v.ciphertext))
		c.hexBlock(v.ciphertext, "")
		c.printf(";\n")
	}
	c.printf("static const gv_implicit_segment_t goldvec_implicit_segments[%d] = {\n", len(impVecs))
	for i, v := range impVecs {
		c.printf("    {\n")
		if len(v.plaintext) > 0 {
			c.printf("        gv_imp_pt_%d, %d, /* plaintext */\n", i, len(v.plaintext))
		} else {
			c.printf("        NULL, 0, /* plaintext（空） */\n")
		}
		c.printf("        gv_imp_ct_%d, %d, /* ciphertext（无 nonce 前缀） */\n", i, len(v.ciphertext))
		c.printf("    },\n")
	}
	c.printf("};\n\n")

	c.printf(`/* user hint 替换前/后期望值：
 * post_nonce[20:24] = SHA256(username || pre_nonce[0:16])[:4]，其余字节不变。
 * 第 2 组用户名为 64 字节（MaxUserNameLen 边界）。 */
`)
	c.printf("static const gv_user_hint_vector_t goldvec_user_hint_vectors[%d] = {\n", len(hintVecs))
	for _, v := range hintVecs {
		c.printf("    {\n        %s, /* username（%d 字节） */\n", cString(v.user), len(v.user))
		c.printf("        /* pre_nonce */ ")
		c.hexBlock(v.pre, "        ")
		c.printf(",\n        /* post_nonce */ ")
		c.hexBlock(v.post, "        ")
		c.printf(",\n    },\n")
	}
	c.printf("};\n")
	return nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: goldvec key|cipher|segment|stream|packet <out.c> | stream-check|packet-check <wire.bin>\n")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "key":
		err = cmdKey(os.Args[2])
	case "cipher":
		err = cmdCipher(os.Args[2])
	case "segment":
		err = cmdSegment(os.Args[2])
	case "stream":
		err = cmdStream(os.Args[2])
	case "stream-check":
		err = cmdStreamCheck(os.Args[2])
	case "packet":
		err = cmdPacket(os.Args[2])
	case "packet-check":
		err = cmdPacketCheck(os.Args[2])
	default:
		fmt.Fprintf(os.Stderr, "usage: goldvec key|cipher|segment|stream|packet <out.c> | stream-check|packet-check <wire.bin>\n")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "goldvec: %v\n", err)
		os.Exit(1)
	}
}
