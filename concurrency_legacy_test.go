// free signals: https://194-242-56-10.sslip.io/m/gh
// SPDX-License-Identifier: Apache-2.0 OR MIT

package secretstream55

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hazyhaar/go-secretstream/internal/engine"
)

func v1GoldenKeyAndWire(t *testing.T, name string) ([]byte, []byte) {
	t.Helper()
	key, err := hex.DecodeString("515c4b7665101f0a3924d3decdf8e792818cbba655404f7a6914030e3d28d7c2")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := os.ReadFile(filepath.Join("testdata", "v1", name+".wire"))
	if err != nil {
		t.Fatalf("wire %s: %v", name, err)
	}
	return key, wire
}

// TestNewDecryptor_RejectsV1 : sans magic v2, NewDecryptor refuse le flux au
// lieu de basculer en silence vers le décodeur v1.
func TestNewDecryptor_RejectsV1(t *testing.T) {
	for _, name := range []string{"empty", "ad1000", "three"} {
		key, wire := v1GoldenKeyAndWire(t, name)
		_, err := NewDecryptor(bytes.NewReader(wire), key)
		if err == nil || !strings.Contains(err.Error(), "format non reconnu ou magic v2 manquant") {
			t.Fatalf("%s: NewDecryptor devait refuser un flux v1, err=%v", name, err)
		}
	}
}

// TestLegacyV1_EmptyStreamIsTruncated : un flux v1 réduit à son en-tête
// (24 octets, aucune trame) doit produire une erreur de flux tronqué, et non
// un io.EOF qui passerait pour un flux vide valide.
func TestLegacyV1_EmptyStreamIsTruncated(t *testing.T) {
	key, wire := v1GoldenKeyAndWire(t, "empty")
	if len(wire) != HeaderSizeV1 {
		t.Fatalf("archive vide v1: %d octets, attendu %d", len(wire), HeaderSizeV1)
	}
	dec, err := NewLegacyV1Decryptor(bytes.NewReader(wire), key, engine.Default())
	if err != nil {
		t.Fatalf("NewLegacyV1Decryptor: %v", err)
	}
	n, err := dec.Read(make([]byte, 64))
	if n != 0 || err == nil || errors.Is(err, io.EOF) || !strings.Contains(err.Error(), "tronqué") {
		t.Fatalf("flux v1 sans trame: n=%d err=%v, attendu erreur de flux tronqué", n, err)
	}
	// L'erreur est collante.
	if _, err2 := dec.Read(make([]byte, 64)); err2 == nil || errors.Is(err2, io.EOF) {
		t.Fatalf("second Read: err=%v, attendu erreur collante", err2)
	}
}

// TestLegacyV1_RejectsV2Header : le constructeur v1 ne relit pas un flux v2.
func TestLegacyV1_RejectsV2Header(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	var wire bytes.Buffer
	enc, err := NewEncryptor(&wire, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLegacyV1Decryptor(bytes.NewReader(wire.Bytes()), key, nil); err == nil {
		t.Fatal("NewLegacyV1Decryptor a accepté un en-tête v2")
	}
}

// TestEncryptor_ConcurrentWrites : des Write concurrents doivent chacun
// consommer un numéro de séquence distinct (donc un nonce distinct) et
// produire un flux entièrement déchiffrable. Sous -race, l'absence de verrou
// se détecte sur seq et wireBuf.
func TestEncryptor_ConcurrentWrites(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	var wire bytes.Buffer
	enc, err := NewEncryptor(&wire, key)
	if err != nil {
		t.Fatal(err)
	}
	const workers, perWorker = 8, 32
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				msg := bytes.Repeat([]byte{byte(w), byte(i)}, 50)
				if _, err := enc.Write(msg); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}

	dec, err := NewDecryptor(bytes.NewReader(wire.Bytes()), key)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	buf := make([]byte, 100)
	for {
		n, err := dec.Read(buf)
		if n > 0 {
			got = append(got, string(buf[:n]))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
	}
	var want []string
	for w := 0; w < workers; w++ {
		for i := 0; i < perWorker; i++ {
			want = append(want, string(bytes.Repeat([]byte{byte(w), byte(i)}, 50)))
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("trames relues %d, attendu %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("trame %d divergente", i)
		}
	}
}

// TestDecryptor_ConcurrentReads : des Read concurrents se partagent les
// trames sans course sur seq, outBuf ni les tampons internes.
func TestDecryptor_ConcurrentReads(t *testing.T) {
	key := bytes.Repeat([]byte{0x24}, 32)
	var wire bytes.Buffer
	enc, err := NewEncryptor(&wire, key)
	if err != nil {
		t.Fatal(err)
	}
	const frames = 256
	for i := 0; i < frames; i++ {
		if _, err := enc.Write(bytes.Repeat([]byte{byte(i)}, 40)); err != nil {
			t.Fatal(err)
		}
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	dec, err := NewDecryptor(bytes.NewReader(wire.Bytes()), key)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	total := 0
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 40)
			for {
				n, err := dec.Read(buf)
				mu.Lock()
				total += n
				mu.Unlock()
				if err == io.EOF {
					return
				}
				if err != nil {
					t.Errorf("Read: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if total != frames*40 {
		t.Fatalf("octets relus %d, attendu %d", total, frames*40)
	}
}
