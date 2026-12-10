# Brouillons d'issues pour golang/go — effacement des secrets de x/crypto/chacha20poly1305 sur amd64

Statut : brouillon, **non posté**. Aucune publication sans aval explicite de l'usager.

## Notes internes avant publication (à retirer du texte posté)

Les deux issues ci-dessous sont ancrées sur des mesures rejouées le 2026-09-24 avec
`go version go1.27.0 linux/amd64`, `golang.org/x/crypto v0.55.0` et un Intel Core i9-14900K.
Le reproducteur vit dans `/tmp/cc20clean/residue_test.go` et le prototype de correctif dans
`/devhoros/docs/audits/buffers/x-crypto-chacha20poly1305-stack-wipe.patch`. Les copies sous `/tmp`
sont éphémères ; le reproducteur est recopié intégralement dans l'issue 1.

Plusieurs éléments du brief initial ont été corrigés parce que la mesure ou la lecture du code les
contredit :

1. Le relevé « RSP-721 » provient de `TestGoogle_StackKeyLingering`
   (`/devhoros/pkg/secretstream55/google_diff_audit_test.go`). Il s'agit de l'indice 721 dans une fenêtre
   qui commence 1 024 octets sous une variable locale de la sonde, et non d'un décalage par rapport à RSP.
   Le texte posté ne cite donc pas de décalage et donne plutôt des nombres de copies dans une fenêtre
   de 4 Kio.
2. Le fichier assembleur de v0.55.0 contient 25 écritures statiques `VMOVDQA Y15, 224(BP)` et
   4 écritures `VMOVDQA Y13, 224(BP)`, et non 66. Le cadre fait 288 octets, dont une zone de travail
   alignée de 256 octets à `0..255(BP)`, puisque BP vaut `(SP+32) &^ 31`.
3. L'affirmation selon laquelle l'état de ronde stocké à `224(BP)` est « une permutation inversible vers
   la clé » n'est pas démontrée : ce créneau ne contient que 32 octets de l'état, et la récupération de
   la clé depuis ce seul créneau n'a pas été établie. Le texte se limite à ce qui a été mesuré.
4. `chacha20poly1305_amd64.go` ne contient aucune boucle d'effacement de `state` à remplacer : le
   tableau n'est jamais effacé. Le correctif **ajoute** donc `clear(state[:])`.
5. Le surcoût « < 3 ns par appel » n'est pas établi. Deux passages épinglés sur un seul cœur
   (n = 12 chacun) ne montrent aucune différence significative sur Seal et Open ; le premier passage
   donnait +5,35 % sur XChaCha Seal (p = 0,000), que le second n'a pas reproduit (p = 0,932). Sur cette
   machine, le bruit de fond de ±10 à 20 % empêche de résoudre un surcoût de quelques nanosecondes.
6. L'état du nonce n'est pas secret : l'issue 2 ne propose pas de l'effacer, et son titre a été
   ajusté en conséquence.
7. `runtime/secret` (`GOEXPERIMENT=runtimesecret`) est présent dans go1.27.0 et, mesuré sur le code
   amont inchangé, `secret.Do` efface déjà toutes les traces relevées ici. L'argument des deux issues
   est donc celui d'un durcissement du comportement par défaut, et non d'une lacune sans remède.
8. Mesurée par variantes, l'issue 2 n'a aucun effet observable si elle est appliquée seule, car la
   sous-clé survit aussi dans `state` et dans la zone de travail de l'assembleur. Elle n'a de sens
   qu'avec l'issue 1. Il est recommandé de la poster comme complément de l'issue 1, ou de fusionner
   les deux.
9. Non vérifié : la politique de sécurité de Go classerait ce type de durcissement, sans vulnérabilité
   exploitable à distance, dans la voie publique du tracker plutôt que par `security@golang.org`.
   Ce point est à relire sur https://go.dev/security/policy avant de poster.

---

## Issue 1

**Title:** `x/crypto/chacha20poly1305: key and Poly1305 key material left on the stack after Seal/Open on amd64`

### Go version

```
go version go1.27.0 linux/amd64
golang.org/x/crypto v0.55.0
```

The same code path is used by all Go versions supported by x/crypto; only the versions above were tested.

### Output of `go env` (abridged)

```
GOARCH='amd64'
GOOS='linux'
GOAMD64='v1'
CPU: Intel(R) Core(TM) i9-14900K (AVX2, BMI2)
```

### What did you do?

I called `Seal` and `Open` from `chacha20poly1305.New` and `chacha20poly1305.NewX` with a known key
on a CPU where the AVX2 assembly path is selected. Right after each call returned, I copied the 4 KiB
of stack immediately below the caller's frame (the stack that the call used and released) and counted
the occurrences of the secrets in it. The stack region is zeroed before each call, so every match
comes from the call itself.

Reproducer (`go test -v` in a module that requires `golang.org/x/crypto`):

```go
package residue

import (
	"bytes"
	"crypto/cipher"
	"testing"
	"unsafe"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

var sink []byte

// scrub zeroes the stack region that the AEAD call will use next.
//
//go:noinline
func scrub() {
	var z [8192]byte
	for i := range z {
		z[i] = 0
	}
	sink = z[:1:1]
}

//go:noinline
func seal(a cipher.AEAD, nonce, pt []byte) { sink = a.Seal(nil, nonce, pt, nil) }

//go:noinline
func open(a cipher.AEAD, nonce, ct []byte) {
	out, err := a.Open(nil, nonce, ct, nil)
	if err != nil {
		panic(err)
	}
	sink = out
}

// deadStack copies the 4 KiB immediately below the caller's frame, which is
// the stack the AEAD call used and then released.
//
//go:noinline
func deadStack() []byte {
	var anchor byte
	sp := uintptr(unsafe.Pointer(&anchor))
	out := make([]byte, 4096)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(sp-4096)), 4096))
	return out
}

func check(t *testing.T, name string, a cipher.AEAD, nonce []byte, secrets map[string][]byte) {
	pt := make([]byte, 1024)
	for _, op := range []string{"Seal", "Open"} {
		scrub()
		if op == "Seal" {
			seal(a, nonce, pt)
		} else {
			ct := a.Seal(nil, nonce, pt, nil)
			scrub()
			open(a, nonce, ct)
		}
		stack := deadStack()
		for _, label := range []string{"key", "subkey", "poly1305 key"} {
			if s, ok := secrets[label]; ok {
				t.Logf("%s.%s: %-12s full=%d first16=%d last16=%d", name, op, label,
					bytes.Count(stack, s), bytes.Count(stack, s[:16]), bytes.Count(stack, s[16:]))
			}
		}
	}
}

func TestStackResidue(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xA0 + i)
	}

	nonce := make([]byte, 12)
	nonce[4] = 1
	a, _ := chacha20poly1305.New(key)
	check(t, "ChaCha20Poly1305", a, nonce, map[string][]byte{
		"key": key, "poly1305 key": polyKey(key, nonce),
	})

	xnonce := make([]byte, 24)
	xnonce[0] = 7
	subkey, _ := chacha20.HChaCha20(key, xnonce[:16])
	inner := make([]byte, 12)
	copy(inner[4:], xnonce[16:])
	x, _ := chacha20poly1305.NewX(key)
	check(t, "XChaCha20Poly1305", x, xnonce, map[string][]byte{
		"key": key, "subkey": subkey, "poly1305 key": polyKey(subkey, inner),
	})
}

// polyKey returns the 32-byte Poly1305 one-time key (r || s) for (key, nonce).
func polyKey(key, nonce []byte) []byte {
	c, _ := chacha20.NewUnauthenticatedCipher(key, nonce)
	pk := make([]byte, 32)
	c.XORKeyStream(pk, pk)
	return pk
}
```

### What did you see happen?

With x/crypto v0.55.0 unmodified:

```
ChaCha20Poly1305.Seal: key          full=1 first16=2 last16=2
ChaCha20Poly1305.Seal: poly1305 key full=0 first16=0 last16=1
ChaCha20Poly1305.Open: key          full=2 first16=3 last16=3
ChaCha20Poly1305.Open: poly1305 key full=0 first16=0 last16=1
XChaCha20Poly1305.Seal: key          full=0 first16=0 last16=0
XChaCha20Poly1305.Seal: subkey       full=1 first16=2 last16=3
XChaCha20Poly1305.Seal: poly1305 key full=0 first16=0 last16=1
XChaCha20Poly1305.Open: key          full=0 first16=0 last16=0
XChaCha20Poly1305.Open: subkey       full=2 first16=3 last16=4
XChaCha20Poly1305.Open: poly1305 key full=0 first16=0 last16=1
```

After a single `Seal` or `Open`, the released stack still holds one or two contiguous copies of the
256-bit key (the HChaCha20 subkey in the XChaCha20 case), additional 16-byte halves of it, and the
`s` half of the Poly1305 one-time key. The `r` half is not found in its raw form, which is consistent
with it being stored after clamping. The counts are stable across repeated runs.

Reading the code accounts for these copies:

* `seal` and `open` in `chacha20poly1305_amd64.go` build the ChaCha20 input matrix in a local
  `var state [16]uint32`, where words 4 to 11 are the key bytes verbatim, and never clear it.
* `chacha20Poly1305Seal` and `chacha20Poly1305Open` in `chacha20poly1305_amd64.s` use a 288-byte
  frame with a 32-byte-aligned scratch area at `0..255(BP)`. That area receives the Poly1305 key
  (`r` at `0(BP)`, `s` at `16(BP)`), the broadcast key rows (`32(BP)`, `64(BP)`) and spilled round
  state (`224(BP)` is written by 25 `VMOVDQA Y15` and 4 `VMOVDQA Y13` stores). It is never cleared
  before `RET`.
* The assembly exits AVX2 code with `VZEROUPPER` only (5 sites, no `VZEROALL`), which clears bits
  128 to 255 of the vector registers but leaves X0 to X15 as they were. Register contents at return
  were not measured, so this report only notes that they may still hold key-dependent data.

### What did you expect to see?

No copy of the key, the derived subkey or the Poly1305 one-time key in the stack that the call
released. This is not a claim of an exploitable vulnerability on its own: an attacker would need
a separate memory disclosure primitive (core dump, swap, a later out-of-bounds read, a reused
goroutine stack). It is a request for the same lifetime hygiene that other AEAD implementations
apply by default.

### Proposed fix

A prototype is attached as a diff against v0.55.0. For measurement it edits the generated
`chacha20poly1305_amd64.s` directly; the real CL would make the same change in the Avo generator
named in the file header (`chacha20poly1305_amd64_asm.go`) and regenerate the file.

1. Before the single `RET` of each of `chacha20Poly1305Open` and `chacha20Poly1305Seal`, zero the
   256-byte scratch area and all vector registers:

   ```
   VPXOR   Y0, Y0, Y0
   VMOVDQA Y0, (BP)
   VMOVDQA Y0, 32(BP)
   ...
   VMOVDQA Y0, 224(BP)
   VZEROALL
   ```

   Each function has exactly one `RET`, so a single epilogue per function covers every exit.
   Both functions already execute `VZEROUPPER` unconditionally on entry, and the Go wrappers
   only call them when `useAVX2` is true, so the epilogue introduces no new ISA requirement.
   `VZEROALL` also avoids any AVX-to-SSE transition penalty for the caller.

2. In `chacha20poly1305_amd64.go`, clear the input matrix once the assembly returns:

   ```go
   	chacha20Poly1305Seal(out[:], state[:], plaintext, additionalData)
   +	clear(state[:])
   	return ret
   ```

   and in `open`, keep the result in a local, call `clear(state[:])`, then branch on the result.

With both changes, and the XChaCha20 change proposed in the companion issue, the reproducer reports
zero matches for every secret, in both `Seal` and `Open`. Measured per part: the assembly epilogue
alone leaves one copy of the key in `Open`, which comes from `state`; the `clear(state[:])` alone
changes nothing measurable, because the assembly scratch area still holds the key.

`go test ./chacha20poly1305/` and `go vet ./chacha20poly1305/` pass with the prototype applied.

**Cost.** Benchmarks with 64-byte messages, pinned to one P-core (`taskset -c 4`, `-cpu 1`,
`-count=12`, `-benchtime=2000000x`), two independent runs:

```
          run 1 (orig → fix)          run 2 (orig → fix)
Seal64    128.2n → 131.2n  ~ p=0.514  143.5n → 140.7n  ~ p=0.619
Open64    151.1n → 133.3n  ~ p=0.075  138.2n → 134.2n  ~ p=0.551
XSeal64   204.8n → 215.8n  +5.35%     212.0n → 222.2n  ~ p=0.932
                           p=0.000
```

No run shows a significant difference for `Seal` or `Open`. The +5 % on XChaCha20 `Seal` seen in run
1 did not reproduce in run 2. The noise floor on this machine is about ±10 to 20 %, so these runs
cannot resolve an overhead of a few nanoseconds; a measurement on a quieter machine would be welcome.
Allocations are unchanged at 0 allocs/op.

### Relation to `runtime/secret`

Go 1.27 ships `runtime/secret` behind `GOEXPERIMENT=runtimesecret`. Wrapping the unmodified `Seal` in
`secret.Do` removes every match in the reproducer, so that mechanism already addresses this for
callers that opt in. The change proposed here is complementary: it makes the default behaviour of
the package clean for callers that do not build with the experiment or do not wrap every AEAD call,
at a cost that could not be distinguished from noise. It also keeps the package consistent should
`runtime/secret` later become the recommended approach, since the epilogue has no interaction with it.

### Scope

This issue covers only the amd64 assembly path. The generic Go path (`sealGeneric`, `openGeneric`)
and the other architectures were not examined.

---

## Issue 2

**Title:** `x/crypto/chacha20poly1305: clear the derived HChaCha20 subkey in XChaCha20 Seal/Open`

This is a follow-up to issue 1 (link to be added once issue 1 exists) and only has a measurable
effect together with it.

### Go version

```
go version go1.27.0 linux/amd64
golang.org/x/crypto v0.55.0
```

### What did you do?

I called `Seal` and `Open` on the AEAD returned by `chacha20poly1305.NewX`, with the reproducer from
issue 1.

### What did you see happen?

`(*xchacha20poly1305).Seal` and `Open` derive a 32-byte subkey with `chacha20.HChaCha20`, copy it
into `c.key` of a local `chacha20poly1305` value, and return without clearing either copy. Escape
analysis inlines `HChaCha20`, and `testing.AllocsPerRun` reports 0 allocs/op for both methods, so the
subkey lives on the stack and not on the heap. It stays there until another call happens to overwrite
it.

With the fix from issue 1 applied but not this one, the reproducer still finds 16 bytes of the
subkey after both `Seal` and `Open`:

```
XChaCha20Poly1305.Seal: subkey       full=0 first16=0 last16=1
XChaCha20Poly1305.Open: subkey       full=0 first16=0 last16=1
```

### What did you expect to see?

No part of the derived subkey on the released stack.

### Proposed fix

Clear both copies of the subkey once the inner call returns:

```go
	ret := c.seal(dst, cNonce[:], plaintext, additionalData)
	clear(hKey)
	clear(c.key[:])
	return ret
```

and likewise in `Open` with `ret, err := c.open(...)`. The inner nonce `cNonce` is public and does not
need clearing.

This does not change allocations: both methods stay at 0 allocs/op, and the change is only about
the lifetime of the secret. Applied alone, without issue 1, it removes nothing measurable, because
the subkey is also held in the `state` array and in the assembly scratch area covered by issue 1.
With both changes applied, the reproducer reports zero matches (see issue 1).
