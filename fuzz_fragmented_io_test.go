// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
package secretstream55_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/hazyhaar/go-secretstream/internal/iotorture"
	"github.com/hazyhaar/go-secretstream"
)

// TestTortureFragmentedIO vérifie que secretstream55 ne corrompt jamais silencieusement
// de la donnée lorsque l'E/S sous-jacente est fragmentée octet par octet ou désalignée sur des frontières SIMD.
func TestTortureFragmentedIO(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	testSizes := []int{0, 1, 63, 64, 65, 127, 128, 129, 511, 512, 513, 65535, 65536, 65537, 65536*2 + 17}

	for _, size := range testSizes {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i ^ (i >> 8))
		}

		// 1. Écriture à travers un FragmentedWriter (écritures morcelées et désalignées)
		var wire bytes.Buffer
		fragWriter := &iotorture.FragmentedWriter{W: &wire}
		enc, err := secretstream55.NewEncryptor(fragWriter, key)
		if err != nil {
			t.Fatalf("NewEncryptor failed: %v", err)
		}

		if _, err := enc.Write(payload); err != nil {
			t.Fatalf("Write through FragmentedWriter failed on size %d: %v", size, err)
		}
		if err := enc.Close(); err != nil {
			t.Fatalf("Close failed on size %d: %v", size, err)
		}

		// 2. Déchiffrement à travers un OneByteReader (lecture 1 octet par 1 octet)
		oneByteReader := &iotorture.OneByteReader{R: bytes.NewReader(wire.Bytes())}
		decOneByte, err := secretstream55.NewDecryptor(oneByteReader, key)
		if err != nil {
			t.Fatalf("NewDecryptor with OneByteReader failed on size %d: %v", size, err)
		}

		gotOneByte, err := io.ReadAll(decOneByte)
		if err != nil {
			t.Fatalf("ReadAll with OneByteReader failed on size %d: %v", size, err)
		}
		if !bytes.Equal(gotOneByte, payload) {
			t.Fatalf("CORRUPTION SILENCIEUSE DÉTECTÉE sur OneByteReader pour taille %d !", size)
		}

		// 3. Déchiffrement à travers un FragmentedReader (chunks variables 63, 65, 511, 513)
		fragReader := &iotorture.FragmentedReader{R: bytes.NewReader(wire.Bytes())}
		decFrag, err := secretstream55.NewDecryptor(fragReader, key)
		if err != nil {
			t.Fatalf("NewDecryptor with FragmentedReader failed on size %d: %v", size, err)
		}

		gotFrag, err := io.ReadAll(decFrag)
		if err != nil {
			t.Fatalf("ReadAll with FragmentedReader failed on size %d: %v", size, err)
		}
		if !bytes.Equal(gotFrag, payload) {
			t.Fatalf("CORRUPTION SILENCIEUSE DÉTECTÉE sur FragmentedReader pour taille %d !", size)
		}
	}
}
