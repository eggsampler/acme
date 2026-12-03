package acme

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestEncodeDns01KeyAuthorization(t *testing.T) {
	tests := []struct {
		KeyAuth string
		Encoded string
	}{
		{
			"YLhavngUj1w8B79rUzxB5imUvO8DPyLDHgce89NuMfw.4fqGG7OQog-EV3ovi0b_amhdzVNWxxswDUN9ypYhWpE",
			"vKcNRAl8IQoDxFFQbEmXHgZ8O1rYk3JTFooIfYJDEEU",
		},
	}

	for _, currentTest := range tests {
		e := EncodeDNS01KeyAuthorization(currentTest.KeyAuth)
		if e != currentTest.Encoded {
			t.Fatalf("expected: %s, got: %s", currentTest.Encoded, e)
		}
	}
}

// example account from draft-ietf-acme-dns-persist-04, thumbprint from RFC7638, Section 3.1
var dnsPersistExampleAccount = Account{
	Thumbprint: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
	URL:        "https://ca.example/acct/123",
}

func TestEncodeDNSPersist01accounthash(t *testing.T) {
	// The expected digests are the examples in draft-ietf-acme-dns-persist-04.
	issuerdomain := "authority.example"

	tests := []struct {
		Account        Account
		domain         string
		iswild         bool
		expecteddigest string
	}{
		{ // per domain record
			Account:        dnsPersistExampleAccount,
			domain:         "example.com",
			expecteddigest: "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
		},

		{ // opted out of domain correlation protection
			Account:        dnsPersistExampleAccount,
			domain:         "", // an empty domain is replaced with "*"
			expecteddigest: "authority.example; accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
		},

		{ // test for wildcard policy
			Account:        dnsPersistExampleAccount,
			domain:         "example.com",
			iswild:         true,
			expecteddigest: "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard",
		},
	}

	for _, currentTest := range tests {
		e := EncodeDNSPersist01AccountDigest(issuerdomain, currentTest.Account, currentTest.domain, currentTest.iswild)
		if e != currentTest.expecteddigest {
			t.Fatalf("expected: %s, got: %s", currentTest.expecteddigest, e)
		}
	}
}

// the domain length is a single octet in the digest input, including for lengths of 128 and above
func TestEncodeDNSPersist01LongDomain(t *testing.T) {
	for _, n := range []int{127, 128, 200, 253} {
		domain := strings.Repeat("a", n-len(".example")) + ".example"
		input := append([]byte{byte(n)}, domain+dnsPersistExampleAccount.Thumbprint+dnsPersistExampleAccount.URL...)
		h := sha256.Sum256(input)
		want := "authority.example; accountdigest=sha-256/" + base64.RawURLEncoding.EncodeToString(h[:])
		got := EncodeDNSPersist01AccountDigest("authority.example", dnsPersistExampleAccount, domain, false)
		if got != want {
			t.Errorf("domain of %d octets: expected: %s, got: %s", n, want, got)
		}
	}
}

func TestClient_CraftDNSPersistTXTRecord(t *testing.T) {
	const digest = "accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"
	ident := Identifier{Type: "dns", Value: "example.com"}
	withDirectory := Client{}
	withDirectory.dir.Meta.IssuerDomainNames = []string{"directory.example"}

	tests := []struct {
		name   string
		client Client
		auth   Authorization
		want   string
	}{
		{
			name:   "challenge issuer names come first",
			client: withDirectory,
			auth: Authorization{Identifier: ident, Challenges: []Challenge{
				{Type: ChallengeTypeDNS01},
				{Type: ChallengeTypeDNSPersist01, IssuerDomainNames: []string{"challenge.example", "directory.example"}},
			}},
			want: "challenge.example; " + digest,
		},
		{
			name:   "directory issuer names when the authorization has none",
			client: withDirectory,
			auth:   Authorization{Identifier: ident},
			want:   "directory.example; " + digest,
		},
		{
			name:   "wildcard authorization",
			client: withDirectory,
			auth:   Authorization{Identifier: ident, Wildcard: true},
			want:   "directory.example; " + digest + "; policy=wildcard",
		},
	}
	for _, tt := range tests {
		got, err := tt.client.CraftDNSPersistTXTRecord(dnsPersistExampleAccount, tt.auth)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tt.name, err)
		}
		if got != tt.want {
			t.Errorf("%s: expected: %s, got: %s", tt.name, tt.want, got)
		}
	}

	// no issuer domain names anywhere is an error, not a panic
	if _, err := (Client{}).CraftDNSPersistTXTRecord(dnsPersistExampleAccount, Authorization{Identifier: ident}); err == nil {
		t.Error("expected an error with no issuer domain names")
	}
}

func TestChallenge_UnmarshalIssuerDomainNames(t *testing.T) {
	tests := []struct {
		name string
		json string
		want []string
	}{
		{"current field name", `{"type":"dns-persist-01","issuerDomainNames":["ca.example"]}`, []string{"ca.example"}},
		{"draft-01 field name", `{"type":"dns-persist-01","issuer-domain-names":["ca.example"]}`, []string{"ca.example"}},
		{"current name wins", `{"issuerDomainNames":["new.example"],"issuer-domain-names":["old.example"]}`, []string{"new.example"}},
		{"neither", `{"type":"dns-01","token":"abc"}`, nil},
	}
	for _, tt := range tests {
		var c Challenge
		if err := json.Unmarshal([]byte(tt.json), &c); err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !reflect.DeepEqual(c.IssuerDomainNames, tt.want) {
			t.Errorf("%s: expected: %v, got: %v", tt.name, tt.want, c.IssuerDomainNames)
		}
	}

	// the other fields still decode, including inside an authorization
	var auth Authorization
	if err := json.Unmarshal([]byte(`{"challenges":[{"type":"dns-persist-01","url":"https://ca.example/chal/1","status":"pending","issuer-domain-names":["ca.example"]}]}`), &auth); err != nil {
		t.Fatal(err)
	}
	if len(auth.Challenges) != 1 {
		t.Fatalf("expected 1 challenge, got: %d", len(auth.Challenges))
	}
	c := auth.Challenges[0]
	if c.Type != ChallengeTypeDNSPersist01 || c.URL != "https://ca.example/chal/1" || c.Status != "pending" || len(c.IssuerDomainNames) != 1 {
		t.Errorf("challenge fields not decoded: %+v", c)
	}
}

func TestClient_UpdateChallenge(t *testing.T) {
	account, order := makeOrder(t)
	auth, err := testClient.FetchAuthorization(account, order.Authorizations[0])
	if err != nil {
		t.Fatalf("unexpected error fetching authorization: %v", err)
	}

	chal := auth.ChallengeMap[ChallengeTypeDNS01]

	preChallenge(account, auth, chal)
	defer postChallenge(account, auth, chal)

	updatedChal, err := testClient.UpdateChallenge(account, chal)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if updatedChal.Status != "valid" {
		t.Fatalf("expected valid challenge, got: %s", chal.Status)
	}
}

func TestClient_FetchChallenge(t *testing.T) {
	account, order := makeOrder(t)
	auth, err := testClient.FetchAuthorization(account, order.Authorizations[0])
	if err != nil {
		t.Fatalf("unexpected error fetching authorization: %v", err)
	}

	chal := auth.Challenges[0]

	fetchedChal, err := testClient.FetchChallenge(account, chal.URL)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if chal.Token != fetchedChal.Token {
		t.Fatalf("tokens different")
	}
}

func Test_checkUpdatedChallengeStatus(t *testing.T) {
	tests := []struct {
		Status   string
		Finished bool
		HasError bool
	}{
		{
			Status: "pending",
		},
		{
			Status: "processing",
		},
		{
			Status:   "valid",
			Finished: true,
		},
		{
			Status:   "invalid",
			Finished: true,
			HasError: true,
		},
		{
			Status:   "blah",
			Finished: true,
			HasError: true,
		},
	}
	for _, ct := range tests {
		finished, err := checkUpdatedChallengeStatus(Challenge{
			Status: ct.Status,
		})
		if ct.Finished != finished {
			t.Fatalf("Finished mismatch on status %s, expected: %t got: %t", ct.Status, ct.Finished, finished)
		}
		if ct.HasError && err == nil {
			t.Fatalf("status %s expected error, got none", ct.Status)
		}
		if !ct.HasError && err != nil {
			t.Fatalf("status %s expected no error, got: %v", ct.Status, err)
		}
	}
}
