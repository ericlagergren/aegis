package aegis

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

func unhex(s string) []byte {
	p, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return p
}

func randbuf(n int) []byte {
	p := make([]byte, n)
	if _, err := rand.Read(p); err != nil {
		panic(err)
	}
	return p
}

// TestUpdate128L tests AEGIS-128L's Update routine.
//
// See RFC 10032, Appendix A.2.1.
func TestUpdate128L(t *testing.T) {
	for _, tc := range []struct {
		before state128L
		m      [32]byte
		after  state128L
	}{
		{
			before: state128L{
				uint128{0x9b7e60b24cc873ea, 0x894ecc07911049a3},
				uint128{0x330be08f35300faa, 0x2ebf9a7b0d274658},
				uint128{0x7bbd5bd2b049f7b9, 0xb515cf26fbe7756c},
				uint128{0xc35a00f55ea86c38, 0x86ec5e928f87db18},
				uint128{0x9ebccafce87cab44, 0x6396c4334592c91f},
				uint128{0x58d83e31f256371e, 0x60fc6bb257114601},
				uint128{0x1639b56ea322c885, 0x68a176585bc915de},
				uint128{0x640818ffb57dc0fb, 0xc2e72ae93457e39a},
			},
			m: [32]byte{
				0x03, 0x3e, 0x69, 0x75, 0xb9, 0x48, 0x16, 0x87, 0x9e, 0x42,
				0x91, 0x76, 0x50, 0x95, 0x5a, 0xa0, 0xfc, 0xc1, 0x96, 0x8a,
				0x46, 0xb7, 0xe9, 0x78, 0x61, 0xbd, 0x6e, 0x89, 0xaf, 0x6a,
				0xa5, 0x5f,
			},
			after: state128L{
				uint128{0x596ab773e4433ca0, 0x127c73f60536769d},
				uint128{0x790394041a3d26ab, 0x697bde865014652d},
				uint128{0x38cf49e4b65248ac, 0xd533041b64dd0611},
				uint128{0x16d8e58748f437bf, 0xff1797f780337cee},
				uint128{0x9689ecdf08228c74, 0xd7e3360cca53d0a5},
				uint128{0xa21746bb193a569e, 0x331e1aa985d0d729},
				uint128{0x09d714e6fcf9177a, 0x8ed1cde7e3d259a6},
				uint128{0x61279ba73167f0ab, 0x76f0a11bf203bdff},
			},
		},
	} {
		s := tc.before
		update128L(&s, &tc.m)
		if s != tc.after {
			t.Errorf("expected %#x, got %#x", tc.after, s)
		}
	}
}

// TestVectors128L tests AEGIS-128L's Encrypt routine.
//
// See RFC 10032, Appendix A.2 and https://github.com/jedisct1/rust-aegis/blob/e8f8bba41df8d0e95e8d896f055c472e6d63a162/src/lib.rs#L366
func TestVectors128L(t *testing.T) {
	for _, tc := range []struct {
		name           string
		key            []byte
		nonce          []byte
		additionalData []byte
		plaintext      []byte
		ciphertext     []byte // ciphertext || tag
		err            error
	}{
		{
			name:       "A.2.2",
			key:        unhex("10010000000000000000000000000000"),
			nonce:      unhex("10000200000000000000000000000000"),
			plaintext:  unhex("00000000000000000000000000000000"),
			ciphertext: unhex("c1c0e58bd913006feba00f4b3cc3594e" + "abe0ece80c24868a226a35d16bdae37a"),
		},
		{
			name:       "A.2.3",
			key:        unhex("10010000000000000000000000000000"),
			nonce:      unhex("10000200000000000000000000000000"),
			ciphertext: unhex("c2b879a67def9d74e6c14f708bbcc9b4"),
		},
		{
			name:           "A.2.4",
			key:            unhex("10010000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			plaintext:      unhex("000102030405060708090a0b0c0d0e0f" + "101112131415161718191a1b1c1d1e1f"),
			ciphertext:     unhex("79d94593d8c2119d7e8fd9b8fc77845c" + "5c077a05b2528b6ac54b563aed8efe84" + "cc6f3372f6aa1bb82388d695c3962d9a"),
		},
		{
			name:           "A.2.5",
			key:            unhex("10010000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			plaintext:      unhex("000102030405060708090a0b0c0d"),
			ciphertext:     unhex("79d94593d8c2119d7e8fd9b8fc77" + "5c04b3dba849b2701effbe32c7f0fab7"),
		},
		{
			name:           "A.2.6",
			key:            unhex("10010000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000"),
			additionalData: unhex("000102030405060708090a0b0c0d0e0f" + "101112131415161718191a1b1c1d1e1f" + "20212223242526272829"),
			plaintext:      unhex("101112131415161718191a1b1c1d1e1f" + "202122232425262728292a2b2c2d2e2f" + "3031323334353637"),
			ciphertext:     unhex("b31052ad1cca4e291abcf2df3502e6bd" + "b1bfd6db36798be3607b1f94d34478aa" + "7ede7f7a990fec10" + "7542a745733014f9474417b337399507"),
		},
		{
			name:           "A.2.7",
			key:            unhex("10000200000000000000000000000000"),
			nonce:          unhex("10010000000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			ciphertext:     unhex("79d94593d8c2119d7e8fd9b8fc77" + "5c04b3dba849b2701effbe32c7f0fab7"),
			err:            errOpen,
		},
		{
			name:           "A.2.8",
			key:            unhex("10010000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			ciphertext:     unhex("79d94593d8c2119d7e8fd9b8fc78" + "5c04b3dba849b2701effbe32c7f0fab7"),
			err:            errOpen,
		},
		{
			name:           "A.2.9",
			key:            unhex("10010000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000"),
			additionalData: unhex("0001020304050608"),
			ciphertext:     unhex("79d94593d8c2119d7e8fd9b8fc77" + "5c04b3dba849b2701effbe32c7f0fab7"),
			err:            errOpen,
		},
		{
			name:           "A.2.10",
			key:            unhex("10010000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			ciphertext:     unhex("79d94593d8c2119d7e8fd9b8fc77" + "6c04b3dba849b2701effbe32c7f0fab8"),
			err:            errOpen,
		},
		{
			name:       "zero-key-nonce",
			key:        unhex("00000000000000000000000000000000"),
			nonce:      unhex("00000000000000000000000000000000"),
			plaintext:  unhex("00000000000000000000000000000000"),
			ciphertext: unhex("41de9000a7b5e40e2d68bb64d99ebb19f4d997cc9b94227ada4fe4165422b1c8"),
		},
		{
			name:       "zero-key-nonce-empty",
			key:        unhex("00000000000000000000000000000000"),
			nonce:      unhex("00000000000000000000000000000000"),
			ciphertext: unhex("83cc600dc4e3e7e62d4055826174f149"),
		},
		{
			name:           "jedisct1/rust-aegis",
			key:            []byte("YELLOW SUBMARINE"),
			nonce:          make([]byte, 16),
			additionalData: []byte("Comment numero un"),
			plaintext:      []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."),
			ciphertext: []byte{
				// Ciphertext
				137, 147, 98, 134, 30, 108, 100, 90, 185, 139, 110, 255, 169,
				201, 98, 232, 138, 159, 166, 71, 169, 80, 96, 205, 2, 109, 22,
				101, 71, 138, 231, 79, 130, 148, 159, 175, 131, 148, 166, 200,
				180, 159, 139, 138, 80, 104, 188, 50, 89, 53, 204, 111, 12,
				212, 196, 143, 98, 25, 129, 118, 132, 115, 95, 13, 232, 167,
				13, 59, 19, 143, 58, 59, 42, 206, 238, 139, 2, 251, 194, 222,
				185, 59, 143, 116, 231, 175, 233, 67, 229, 11, 219, 127, 160,
				215, 89, 217, 109, 89, 76, 225, 102, 118, 69, 94, 252, 2, 69,
				205, 251, 65, 159, 177, 3, 101,
				// Tag
				16, 244, 133, 167, 76, 40, 56, 136, 6, 235, 61, 139, 252, 7,
				57, 150,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aead, err := New(tc.key)
			if err != nil {
				t.Error(err)
			}
			var ciphertext []byte
			if tc.err == nil {
				ciphertext = aead.Seal(nil, tc.nonce, tc.plaintext, tc.additionalData)
				if !bytes.Equal(ciphertext, tc.ciphertext) {
					t.Errorf("%s: expected %#x, got %#x", tc.name, tc.ciphertext, ciphertext)
				}
			}
			plaintext, err := aead.Open(nil, tc.nonce, tc.ciphertext, tc.additionalData)
			if !errors.Is(err, tc.err) {
				t.Errorf("expected %v, got %v", tc.err, err)
			}
			if !bytes.Equal(plaintext, tc.plaintext) {
				t.Errorf("%s: expected %#x, got %#x", tc.name, tc.plaintext, plaintext)
			}
		})
	}
}

// TestUpdate256 tests AEGIS-256's Update routine.
//
// See RFC 10032, Appendix A.3.1.
func TestUpdate256(t *testing.T) {
	for _, tc := range []struct {
		before state256
		m      [16]byte
		after  state256
	}{
		{
			before: state256{
				uint128{0x1fa1207ed76c86f2, 0xc4bb40e8b395b43e},
				uint128{0xb44c375e6c1e1978, 0xdb64bcd12e9e332f},
				uint128{0x0dab84bfa9f02264, 0x32ff630f233d4e5b},
				uint128{0xd7ef65c9b93e8ee6, 0x0c75161407b066e7},
				uint128{0xa760bb3da073fbd9, 0x2bdc24734b1f56fb},
				uint128{0xa828a18d6a964497, 0xac6e7e53c5f55c73},
			},
			m: [16]byte{0xb1, 0x65, 0x61, 0x7e, 0xd0, 0x4a, 0xb7, 0x38, 0xaf, 0xb2, 0x61, 0x2c, 0x6d, 0x18, 0xa1, 0xec},
			after: state256{
				uint128{0xe6bc643bae82dfa3, 0xd991b1b323839dcd},
				uint128{0x648578232ba0f2f0, 0xa3677f617dc052c3},
				uint128{0xea788e0e572044a4, 0x6059212dd007a789},
				uint128{0x2f1498ae19b80da1, 0x3fba698f088a8590},
				uint128{0xa54c2ee95e8c2a2c, 0x3dae2ec743ae6b86},
				uint128{0xa3240fceb68e32d5, 0xd114df1b5363ab67},
			},
		},
	} {
		s := tc.before
		update256(&s, &tc.m)
		if s != tc.after {
			t.Errorf("expected %#x, got %#x", tc.after, s)
		}
	}
}

// TestVectors256 tests AEGIS-256's Encrypt routine.
//
// See RFC 10032, Appendix A.3.
func TestVectors256(t *testing.T) {
	for _, tc := range []struct {
		name           string
		key            []byte
		nonce          []byte
		additionalData []byte
		plaintext      []byte
		ciphertext     []byte // ciphertext || tag
		err            error
	}{
		{
			name:       "A.3.2",
			key:        unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:      unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			plaintext:  unhex("00000000000000000000000000000000"),
			ciphertext: unhex("754fc3d8c973246dcc6d741412a4b236" + "3fe91994768b332ed7f570a19ec5896e"),
		},
		{
			name:       "A.3.3",
			key:        unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:      unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			ciphertext: unhex("e3def978a0f054afd1e761d7553afba3"),
		},
		{
			name:           "A.3.4",
			key:            unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			plaintext:      unhex("000102030405060708090a0b0c0d0e0f" + "101112131415161718191a1b1c1d1e1f"),
			ciphertext:     unhex("f373079ed84b2709faee373584585d60" + "accd191db310ef5d8b11833df9dec711" + "8d86f91ee606e9ff26a01b64ccbdd91d"),
		},
		{
			name:           "A.3.5",
			key:            unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			plaintext:      unhex("000102030405060708090a0b0c0d"),
			ciphertext:     unhex("f373079ed84b2709faee37358458c60b9c2d33ceb058f96e6dd03c215652"),
		},
		{
			name:           "A.3.6",
			key:            unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("000102030405060708090a0b0c0d0e0f" + "101112131415161718191a1b1c1d1e1f" + "20212223242526272829"),
			plaintext:      unhex("101112131415161718191a1b1c1d1e1f" + "202122232425262728292a2b2c2d2e2f" + "3031323334353637"),
			ciphertext:     unhex("57754a7d09963e7c787583a2e7b859bb" + "24fa1e04d49fd550b2511a358e3bca25" + "2a9b1b8b30cc4a67" + "ab8a7d53fd0e98d727accca94925e128"),
		},
		{
			name:           "A.3.7",
			key:            unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			ciphertext:     unhex("f373079ed84b2709faee37358458" + "c60b9c2d33ceb058f96e6dd03c215652"),
			err:            errOpen,
		},
		{
			name:           "A.3.8",
			key:            unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			ciphertext:     unhex("f373079ed84b2709faee37358459" + "c60b9c2d33ceb058f96e6dd03c215652"),
			err:            errOpen,
		},
		{
			name:           "A.3.9",
			key:            unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("0001020304050608"),
			ciphertext:     unhex("f373079ed84b2709faee37358458" + "c60b9c2d33ceb058f96e6dd03c215652"),
			err:            errOpen,
		},
		{
			name:           "A.3.10",
			key:            unhex("10010000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:          unhex("10000200000000000000000000000000" + "00000000000000000000000000000000"),
			additionalData: unhex("0001020304050607"),
			ciphertext:     unhex("f373079ed84b2709faee37358458" + "c60b9c2d33ceb058f96e6dd03c215653"),
			err:            errOpen,
		},
		{
			name:       "zero-key-nonce",
			key:        unhex("00000000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:      unhex("00000000000000000000000000000000" + "00000000000000000000000000000000"),
			plaintext:  unhex("00000000000000000000000000000000"),
			ciphertext: unhex("b98f03a947807713d75a4fff9fc277a6" + "478f3b50dc478ef7d5cf2d0f7cc13180"),
		},
		{
			name:       "zero-key-nonce-empty",
			key:        unhex("00000000000000000000000000000000" + "00000000000000000000000000000000"),
			nonce:      unhex("00000000000000000000000000000000" + "00000000000000000000000000000000"),
			ciphertext: unhex("f7a0878f68bd083e8065354071fc27c3"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aead, err := New(tc.key)
			if err != nil {
				t.Error(err)
			}
			var ciphertext []byte
			if tc.err == nil {
				ciphertext = aead.Seal(nil, tc.nonce, tc.plaintext, tc.additionalData)
				if !bytes.Equal(ciphertext, tc.ciphertext) {
					t.Errorf("%s: expected %#x, got %#x", tc.name, tc.ciphertext, ciphertext)
				}
			}
			plaintext, err := aead.Open(nil, tc.nonce, tc.ciphertext, tc.additionalData)
			if !errors.Is(err, tc.err) {
				t.Errorf("expected %v, got %v", tc.err, err)
			}
			if !bytes.Equal(plaintext, tc.plaintext) {
				t.Errorf("%s: expected %#x, got %#x", tc.name, tc.plaintext, plaintext)
			}
		})
	}
}

type config struct {
	keySize   int
	nonceSize int
	blockSize int
}

var cfg128L = config{
	keySize:   KeySize128L,
	nonceSize: NonceSize128L,
	blockSize: BlockSize128L,
}

var cfg256 = config{
	keySize:   KeySize256,
	nonceSize: NonceSize256,
	blockSize: BlockSize256,
}

// TestRoundTrip tests encrypting and decrypting data.
func TestRoundTrip(t *testing.T) {
	t.Run("AEGIS-128L", func(t *testing.T) {
		testRoundTrip(t, cfg128L)
	})
	t.Run("AEGIS-256", func(t *testing.T) {
		testRoundTrip(t, cfg256)
	})
}

func testRoundTrip(t *testing.T, cfg config) {
	key := make([]byte, cfg.keySize)
	nonce := make([]byte, cfg.nonceSize)
	plaintext := randbuf(cfg.blockSize * 50)
	additionalData := randbuf(len(plaintext))

	for i := 0; i < len(plaintext); i++ {
		if _, err := rand.Read(key); err != nil {
			panic(err)
		}
		if _, err := rand.Read(nonce); err != nil {
			panic(err)
		}
		plaintext := plaintext[:i]
		additionalData := additionalData[:i]

		aead, err := New(key)
		if err != nil {
			t.Error(err)
		}
		ciphertext := aead.Seal(nil, nonce, plaintext, additionalData)
		got, err := aead.Open(nil, nonce, ciphertext, additionalData)
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("%d: expected %#x, got %#x", i, plaintext, got)
		}
	}
}

// TestTampered tests decrypting tampered data.
func TestTampered(t *testing.T) {
	t.Run("AEGIS-128L", func(t *testing.T) {
		testTampered(t, cfg128L)
	})
	t.Run("AEGIS-256", func(t *testing.T) {
		testTampered(t, cfg256)
	})
}

func testTampered(t *testing.T, cfg config) {
	key := make([]byte, cfg.keySize)
	nonce := make([]byte, cfg.nonceSize)
	plaintext := randbuf(cfg.blockSize * 50)
	additionalData := randbuf(len(plaintext))
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}

	aead, err := New(key)
	if err != nil {
		t.Error(err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, additionalData)

	// Ciphertext
	for i := range ciphertext {
		got, err := aead.Open(nil, nonce, ciphertext, additionalData)
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("%d: expected %#x, got %#x", i, plaintext, got)
		}
		ciphertext[i]++
		_, err = aead.Open(nil, nonce, ciphertext, additionalData)
		if !errors.Is(err, errOpen) {
			t.Errorf("%d: expected %v, got %v", i, errOpen, err)
		}
		ciphertext[i]--
	}

	// Additional Data
	for i := range additionalData {
		got, err := aead.Open(nil, nonce, ciphertext, additionalData)
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("%d: expected %#x, got %#x", i, plaintext, got)
		}
		additionalData[i]++
		_, err = aead.Open(nil, nonce, ciphertext, additionalData)
		if !errors.Is(err, errOpen) {
			t.Errorf("%d: expected %v, got %v", i, errOpen, err)
		}
		additionalData[i]--
	}

	// Key
	for i := range key {
		aead, err := New(key)
		if err != nil {
			t.Error(err)
		}
		got, err := aead.Open(nil, nonce, ciphertext, additionalData)
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("%d: expected %#x, got %#x", i, plaintext, got)
		}
		key[i]++
		aead, err = New(key)
		if err != nil {
			t.Error(err)
		}
		_, err = aead.Open(nil, nonce, ciphertext, additionalData)
		if !errors.Is(err, errOpen) {
			t.Errorf("%d: expected %v, got %v", i, errOpen, err)
		}
		key[i]--
	}
}

// TestInPlace tests in-place encryption and decryption.
func TestInPlace(t *testing.T) {
	t.Run("AEGIS-128L", func(t *testing.T) {
		testInPlace(t, cfg128L)
	})
	t.Run("AEGIS-256", func(t *testing.T) {
		testInPlace(t, cfg256)
	})
}

func testInPlace(t *testing.T, cfg config) {
	key := make([]byte, cfg.keySize)
	nonce := make([]byte, cfg.nonceSize)
	plaintext := make([]byte, cfg.blockSize*50)
	additionalData := randbuf(len(plaintext))

	for i := 0; i < len(plaintext); i++ {
		if _, err := rand.Read(key); err != nil {
			panic(err)
		}
		if _, err := rand.Read(nonce); err != nil {
			panic(err)
		}
		plaintext := plaintext[:i]
		for i := range plaintext {
			plaintext[i] = byte(i)
		}
		additionalData := additionalData[:i]

		aead, err := New(key)
		if err != nil {
			t.Error(err)
		}
		ciphertext := aead.Seal(plaintext[:0], nonce, plaintext[:i], additionalData)
		got, err := aead.Open(ciphertext[:0], nonce, ciphertext, additionalData)
		if err != nil {
			t.Error(err)
		}
		for i, c := range got {
			if c != byte(i) {
				t.Errorf("bad value at index %d: %#x", i, c)
			}
		}
	}
}

// RFC 10032, Sections 3 and 4, define P_MAX, A_MAX and C_MAX in bytes.
func TestLengthLimits(t *testing.T) {
	const max = 1<<61 - 1
	for _, tc := range []struct {
		name      string
		got, want uint64
	}{
		{"MaxPlaintextSize128L", MaxPlaintextSize128L, max},
		{"MaxAdditionalDataSize128L", MaxAdditionalDataSize128L, max},
		{"ciphertextMax128L", ciphertextMax128L, max + 16},
		{"MaxPlaintextSize256", MaxPlaintextSize256, max},
		{"MaxAdditionalDataSize256", MaxAdditionalDataSize256, max},
		{"ciphertextMax256", ciphertextMax256, max + 16},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestLengthBlock(t *testing.T) {
	// Both byte counts fit in int32, but their bit counts do not.
	var got [16]byte
	putUint128(got[:], lengthBlock(1<<28, 1<<29))
	want := [16]byte{3: 0x80, 12: 0x01}
	if got != want {
		t.Errorf("length block = %x, want %x", got, want)
	}
}

// TestNew tests the key sizes accepted by New.
func TestNew(t *testing.T) {
	for _, tc := range []struct {
		size int
		ok   bool
	}{
		{0, false},
		{KeySize128L + 1, false},
		{KeySize128L - 1, false},
		{KeySize128L, true},
		{KeySize256 + 1, false},
		{KeySize256 - 1, false},
		{KeySize256, true},
	} {
		_, err := New(make([]byte, tc.size))
		if tc.ok != (err == nil) {
			t.Errorf("unexpected error: %v", err)
		}
	}
}

func BenchmarkSeal16B_128L(b *testing.B) {
	benchmarkSeal(b, KeySize128L, NonceSize128L, make([]byte, 16))
}

func BenchmarkOpen16B_128L(b *testing.B) {
	benchmarkOpen(b, KeySize128L, NonceSize128L, make([]byte, 16))
}

func BenchmarkSeal1K_128L(b *testing.B) {
	benchmarkSeal(b, KeySize128L, NonceSize128L, make([]byte, 1024))
}

func BenchmarkOpen1K_128L(b *testing.B) {
	benchmarkOpen(b, KeySize128L, NonceSize128L, make([]byte, 1024))
}

func BenchmarkSeal4K_128L(b *testing.B) {
	benchmarkSeal(b, KeySize128L, NonceSize128L, make([]byte, 4096))
}

func BenchmarkOpen4K_128L(b *testing.B) {
	benchmarkOpen(b, KeySize128L, NonceSize128L, make([]byte, 4096))
}

func BenchmarkSeal8K_128L(b *testing.B) {
	benchmarkSeal(b, KeySize128L, NonceSize128L, make([]byte, 8*1024))
}

func BenchmarkOpen8K_128L(b *testing.B) {
	benchmarkOpen(b, KeySize128L, NonceSize128L, make([]byte, 8*1024))
}

func BenchmarkSeal16K_128L(b *testing.B) {
	benchmarkSeal(b, KeySize128L, NonceSize128L, make([]byte, 16*1024))
}

func BenchmarkOpen16K_128L(b *testing.B) {
	benchmarkOpen(b, KeySize128L, NonceSize128L, make([]byte, 16*1024))
}

func BenchmarkSeal16B_256(b *testing.B) {
	benchmarkSeal(b, KeySize256, NonceSize256, make([]byte, 16))
}

func BenchmarkOpen16B_256(b *testing.B) {
	benchmarkOpen(b, KeySize256, NonceSize256, make([]byte, 16))
}

func BenchmarkSeal1K_256(b *testing.B) {
	benchmarkSeal(b, KeySize256, NonceSize256, make([]byte, 1024))
}

func BenchmarkOpen1K_256(b *testing.B) {
	benchmarkOpen(b, KeySize256, NonceSize256, make([]byte, 1024))
}

func BenchmarkSeal4K_256(b *testing.B) {
	benchmarkSeal(b, KeySize256, NonceSize256, make([]byte, 4096))
}

func BenchmarkOpen4K_256(b *testing.B) {
	benchmarkOpen(b, KeySize256, NonceSize256, make([]byte, 4096))
}

func BenchmarkSeal8K_256(b *testing.B) {
	benchmarkSeal(b, KeySize256, NonceSize256, make([]byte, 8*1024))
}

func BenchmarkOpen8K_256(b *testing.B) {
	benchmarkOpen(b, KeySize256, NonceSize256, make([]byte, 8*1024))
}

func BenchmarkSeal16K_256(b *testing.B) {
	benchmarkSeal(b, KeySize256, NonceSize256, make([]byte, 16*1024))
}

func BenchmarkOpen16K_256(b *testing.B) {
	benchmarkOpen(b, KeySize256, NonceSize256, make([]byte, 16*1024))
}

func benchmarkSeal(b *testing.B, keySize, nonceSize int, buf []byte) {
	b.ReportAllocs()
	b.SetBytes(int64(len(buf)))

	key := make([]byte, keySize)
	nonce := make([]byte, nonceSize)
	ad := make([]byte, 13)
	aead, err := New(key)
	if err != nil {
		b.Fatal(err)
	}
	var out []byte

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out = aead.Seal(out[:0], nonce, buf, ad)
	}
}

func benchmarkOpen(b *testing.B, keySize, nonceSize int, buf []byte) {
	b.ReportAllocs()
	b.SetBytes(int64(len(buf)))

	key := make([]byte, keySize)
	nonce := make([]byte, nonceSize)
	ad := make([]byte, 13)
	aead, err := New(key)
	if err != nil {
		b.Fatal(err)
	}
	var out []byte
	out = aead.Seal(out[:0], nonce, buf, ad)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := aead.Open(buf[:0], nonce, out, ad)
		if err != nil {
			b.Fatalf("Open: %v", err)
		}
	}
}
