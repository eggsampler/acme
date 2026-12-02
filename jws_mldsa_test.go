//go:build go1.27

package acme

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"testing"
)

var mldsaTestParams = []struct {
	alg    string
	params mldsa.Parameters
}{
	{"ML-DSA-44", mldsa.MLDSA44()},
	{"ML-DSA-65", mldsa.MLDSA65()},
	{"ML-DSA-87", mldsa.MLDSA87()},
}

// verifyMLDSAJWS checks that b is a JWS signed by pub with the expected alg,
// and returns the decoded protected header.
func verifyMLDSAJWS(t *testing.T, b []byte, pub *mldsa.PublicKey, alg string) map[string]interface{} {
	t.Helper()
	var jws jsonWebSignature
	if err := json.Unmarshal(b, &jws); err != nil {
		t.Fatal(err)
	}
	phJSON, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		t.Fatal(err)
	}
	var head map[string]interface{}
	if err := json.Unmarshal(phJSON, &head); err != nil {
		t.Fatal(err)
	}
	if head["alg"] != alg {
		t.Errorf("alg = %v; want %s", head["alg"], alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(jws.Sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(pub, []byte(jws.Protected+"."+jws.Payload), sig, nil); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
	return head
}

func TestJWSEncodeJSONMLDSA(t *testing.T) {
	for _, tt := range mldsaTestParams {
		t.Run(tt.alg, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tt.params)
			if err != nil {
				t.Fatal(err)
			}

			// embedded jwk, as used for newAccount
			b, err := jwsEncodeJSON(struct{ Msg string }{"hello"}, key, noKeyID, "nonce", "url")
			if err != nil {
				t.Fatal(err)
			}
			head := verifyMLDSAJWS(t, b, key.PublicKey(), tt.alg)
			jwk, _ := head["jwk"].(map[string]interface{})
			if jwk["kty"] != "AKP" || jwk["alg"] != tt.alg {
				t.Errorf("jwk = %v; want kty AKP and alg %s", jwk, tt.alg)
			}
			if want := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()); jwk["pub"] != want {
				t.Errorf("jwk pub does not match the public key")
			}

			// kid, as used for every request after newAccount (POST-as-GET here)
			b, err = jwsEncodeJSON(noPayload, key, "https://ca.example/acct/1", "nonce", "url")
			if err != nil {
				t.Fatal(err)
			}
			head = verifyMLDSAJWS(t, b, key.PublicKey(), tt.alg)
			if head["kid"] != "https://ca.example/acct/1" || head["jwk"] != nil {
				t.Errorf("header = %v; want kid and no jwk", head)
			}
		})
	}
}

// opaqueMLDSASigner stands in for an HSM or KMS signer: it exposes an ML-DSA
// public key but is not an *mldsa.PrivateKey. Like ed25519.PrivateKey, it calls
// opts.HashFunc() unconditionally.
type opaqueMLDSASigner struct {
	key *mldsa.PrivateKey
}

func (s opaqueMLDSASigner) Public() crypto.PublicKey { return s.key.Public() }

func (s opaqueMLDSASigner) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, fmt.Errorf("unexpected hash %v", opts.HashFunc())
	}
	return s.key.Sign(rand, message, opts)
}

func TestJWSEncodeJSONMLDSACustomSigner(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	b, err := jwsEncodeJSON(struct{}{}, opaqueMLDSASigner{key}, noKeyID, "nonce", "url")
	if err != nil {
		t.Fatalf("custom ML-DSA crypto.Signer: %v", err)
	}
	verifyMLDSAJWS(t, b, key.PublicKey(), "ML-DSA-44")
}

func TestJWKThumbprintMLDSA(t *testing.T) {
	for _, tt := range mldsaTestParams {
		key, err := mldsa.GenerateKey(tt.params)
		if err != nil {
			t.Fatal(err)
		}
		got, err := JWKThumbprint(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		// RFC 9964: the required members are alg, kty and pub, in that order.
		input := fmt.Sprintf(`{"alg":"%s","kty":"AKP","pub":"%s"}`,
			tt.alg, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
		sum := sha256.Sum256([]byte(input))
		if want := base64.RawURLEncoding.EncodeToString(sum[:]); got != want {
			t.Errorf("%s thumbprint = %s; want %s", tt.alg, got, want)
		}
	}
}
