// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
package secretstream55_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/hazyhaar/go-secretstream"
)

func TestTortureLibsodiumWireAdversarial(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	testSizes := []int{0, 1, 63, 64, 65, 65535, 65536, 65536*2 + 7}

	for _, size := range testSizes {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i)
		}

		var wire bytes.Buffer
		enc, err := secretstream55.NewLibsodiumEncryptor(&wire, key)
		if err != nil {
			t.Fatalf("NewLibsodiumEncryptor failed: %v", err)
		}

		if _, err := enc.Write(payload); err != nil {
			t.Fatalf("Libsodium Write failed on size %d: %v", size, err)
		}
		if err := enc.Close(); err != nil {
			t.Fatalf("Libsodium Close failed on size %d: %v", size, err)
		}

		rawCipher := wire.Bytes()

		// Test A : Déchiffrement nominal
		dec, err := secretstream55.NewLibsodiumDecryptor(bytes.NewReader(rawCipher), key)
		if err != nil {
			t.Fatalf("NewLibsodiumDecryptor failed: %v", err)
		}
		got, err := io.ReadAll(dec)
		if err != nil {
			t.Fatalf("Libsodium ReadAll failed on size %d: %v", size, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("Libsodium Payload corrompu sur taille %d", size)
		}

		// Test B : Troncature avant le bloc terminal TAG_FINAL
		if len(rawCipher) > 32 {
			truncatedCipher := rawCipher[:len(rawCipher)-16]
			decTrunc, err := secretstream55.NewLibsodiumDecryptor(bytes.NewReader(truncatedCipher), key)
			if err == nil {
				_, errRead := io.ReadAll(decTrunc)
				if errRead == nil {
					t.Fatalf("FAILLE LIBSODIUM WIRE : Troncature acceptée sans erreur sur taille %d !", size)
				}
			}
		}
	}
}
