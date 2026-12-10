// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
package secretstream55_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/hazyhaar/go-secretstream"
)

// TestTortureStreamAdversarial teste les coupures, les corruptions, les réallocations et les tronçons asymétriques
func TestTortureStreamAdversarial(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	// 1. Matrice de tailles critiques : frontières 0, 1, 63, 64, 65, ChunkSize-1, ChunkSize, ChunkSize+1, Multi-chunks
	testSizes := []int{0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 65535, 65536, 65537, 65536*2 + 13}

	for _, size := range testSizes {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i ^ (i >> 8))
		}

		var wire bytes.Buffer
		enc, err := secretstream55.NewEncryptor(&wire, key)
		if err != nil {
			t.Fatalf("NewEncryptor failed: %v", err)
		}

		if _, err := enc.Write(payload); err != nil {
			t.Fatalf("Write failed on size %d: %v", size, err)
		}
		if err := enc.Close(); err != nil {
			t.Fatalf("Close failed on size %d: %v", size, err)
		}

		rawCipher := wire.Bytes()

		// Test A : Déchiffrement nominal
		dec, err := secretstream55.NewDecryptor(bytes.NewReader(rawCipher), key)
		if err != nil {
			t.Fatalf("NewDecryptor failed: %v", err)
		}
		got, err := io.ReadAll(dec)
		if err != nil {
			t.Fatalf("ReadAll failed on size %d: %v", size, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("Payload corrompu en nominal sur taille %d", size)
		}

		// Test B : Troncature d'un octet en fin de flux (Coupure de flux avant clôture)
		if len(rawCipher) > 1 {
			truncatedCipher := rawCipher[:len(rawCipher)-1]
			decTrunc, err := secretstream55.NewDecryptor(bytes.NewReader(truncatedCipher), key)
			if err == nil {
				_, errRead := io.ReadAll(decTrunc)
				if errRead == nil {
					t.Fatalf("FAILLE STREAM : Troncature d'un octet acceptée sans erreur sur taille %d !", size)
				}
			}
		}

		// Test C : Corruption du TagFinal
		if len(rawCipher) > 16 {
			corruptedCipher := make([]byte, len(rawCipher))
			copy(corruptedCipher, rawCipher)
			corruptedCipher[len(corruptedCipher)-5] ^= 0x55 // Flip bit dans le MAC final

			decCorrupt, err := secretstream55.NewDecryptor(bytes.NewReader(corruptedCipher), key)
			if err == nil {
				_, errRead := io.ReadAll(decCorrupt)
				if errRead == nil {
					t.Fatalf("FAILLE STREAM : MAC final corrompu accepté sans erreur sur taille %d !", size)
				}
			}
		}

		// Test D : Données parasites injectées après TagFinal
		if len(rawCipher) > 0 {
			extendedCipher := append(rawCipher, []byte("EXTRA_DATA_POST_CLOSE")...)
			decExt, err := secretstream55.NewDecryptor(bytes.NewReader(extendedCipher), key)
			if err == nil {
				_, errRead := io.ReadAll(decExt)
				if errRead == nil {
					t.Fatalf("FAILLE STREAM : Données après TagFinal acceptées sans erreur sur taille %d !", size)
				}
			}
		}
	}
}
