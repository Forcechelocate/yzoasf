// free signals: https://194-242-56-10.sslip.io/m/gh
// SPDX-License-Identifier: Apache-2.0 OR MIT

package secretstream55

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type v1GoldenManifest struct {
	KeyHex string `json:"key_hex"`
	Cases  []struct {
		Name      string `json:"name"`
		Wire      string `json:"wire"`
		Plain     string `json:"plain"`
		AD        string `json:"ad"`
		Fragments []int  `json:"fragments"`
	} `json:"cases"`
}

// TestV1Golden_NewDecryptorBitExact relit les archives v1 figées avant le
// passage au format v2, par le constructeur explicite NewLegacyV1Decryptor.
// Le clair rendu doit être identique octet pour octet. L'archive vide (en-tête
// seul, aucune trame) est refusée comme flux tronqué : v1 n'a pas de bloc
// final qui distinguerait un flux vide d'un flux coupé après l'en-tête.
func TestV1Golden_NewDecryptorBitExact(t *testing.T) {
	dir := filepath.Join("testdata", "v1")
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("manifest v1: %v", err)
	}
	var man v1GoldenManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatalf("manifest v1 json: %v", err)
	}
	key, err := hex.DecodeString(man.KeyHex)
	if err != nil || len(key) != 32 {
		t.Fatalf("clé golden: %v len=%d", err, len(key))
	}

	for _, c := range man.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			wire, err := os.ReadFile(filepath.Join(dir, c.Wire))
			if err != nil {
				t.Fatalf("wire: %v", err)
			}
			want, err := os.ReadFile(filepath.Join(dir, c.Plain))
			if err != nil {
				t.Fatalf("plain: %v", err)
			}
			if c.Name == "empty" && len(wire) != HeaderSizeV1 {
				t.Fatalf("archive vide v1: en-tête %d, attendu %d", len(wire), HeaderSizeV1)
			}

			dec, err := NewLegacyV1Decryptor(bytes.NewReader(wire), key, nil)
			if err != nil {
				t.Fatalf("NewLegacyV1Decryptor: %v", err)
			}
			var ad []byte
			if c.AD != "" {
				ad = []byte(c.AD)
			}
			var got []byte
			buf := make([]byte, 32*1024)
			for {
				n, err := dec.ReadWithAD(buf, ad)
				got = append(got, buf[:n]...)
				if err == io.EOF {
					break
				}
				if err != nil {
					if len(want) == 0 && n == 0 && strings.Contains(err.Error(), "tronqué") {
						return
					}
					t.Fatalf("ReadWithAD: %v (got %d want %d)", err, len(got), len(want))
				}
				if n == 0 {
					t.Fatalf("n=0 sans EOF")
				}
			}
			if len(want) == 0 {
				t.Fatalf("archive v1 vide acceptée comme flux valide")
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("clair divergent: got %d want %d", len(got), len(want))
			}
		})
	}
}
