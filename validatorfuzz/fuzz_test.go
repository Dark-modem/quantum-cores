package validatorfuzz

import (
	"math/rand"
	"strings"
	"testing"
)

func validConfig(core string) Config {
	return Config{Core: core, MethodID: 1, Method: "m",
		EndpointLabel: "dc-ir-1", Port: 8080,
		SecretRef: "secret://" + core + "/key"}
}

// Property: every core accepts method_id 1..count and rejects outside.
func TestPropertyMethodIDRange(t *testing.T) {
	for core, count := range MethodCounts {
		for id := -2; id <= count+2; id++ {
			cfg := validConfig(core)
			cfg.MethodID = id
			valid := len(Validate(cfg)) == 0
			want := id >= 1 && id <= count
			if valid != want {
				t.Fatalf("%s id %d valid=%v want %v", core, id, valid, want)
			}
		}
	}
}

// Property: port 0 or 1024..65535 accepted, everything else rejected.
func TestPropertyPortRange(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		port := rng.Intn(140000) - 2000
		cfg := validConfig("ctunnel")
		cfg.Port = port
		valid := len(Validate(cfg)) == 0
		want := port == 0 || (port >= 1024 && port <= 65535)
		if valid != want {
			t.Fatalf("port %d valid=%v want %v", port, valid, want)
		}
	}
}

// Property: secret_ref accepted only with the secret:// prefix.
func TestPropertySecretRefPrefix(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	alphabet := []rune("secret:/abz09-_")
	for i := 0; i < 2000; i++ {
		length := rng.Intn(24)
		var builder strings.Builder
		for j := 0; j < length; j++ {
			builder.WriteRune(alphabet[rng.Intn(len(alphabet))])
		}
		ref := builder.String()
		cfg := validConfig("frp")
		cfg.SecretRef = ref
		valid := len(Validate(cfg)) == 0
		want := ref == "" || strings.HasPrefix(ref, "secret://")
		if valid != want {
			t.Fatalf("secret_ref %q valid=%v want %v", ref, valid, want)
		}
	}
}

// Property: embedded secret fields are always rejected.
func TestPropertyEmbeddedSecretRejected(t *testing.T) {
	for _, field := range []string{"secret", "token", "password", "private_key", "psk"} {
		cfg := validConfig("gost")
		cfg.Embedded = map[string]string{field: "value"}
		if len(Validate(cfg)) == 0 {
			t.Fatalf("field %s accepted", field)
		}
	}
}

// Property: endpoint label length 1..128 accepted, outside rejected.
func TestPropertyEndpointLabelLength(t *testing.T) {
	for _, length := range []int{0, 1, 64, 128, 129, 256} {
		cfg := validConfig("xray")
		cfg.EndpointLabel = strings.Repeat("a", length)
		valid := len(Validate(cfg)) == 0
		want := length >= 1 && length <= 128
		if valid != want {
			t.Fatalf("length %d valid=%v want %v", length, valid, want)
		}
	}
}

func FuzzValidate(f *testing.F) {
	f.Add("ctunnel", 1, "m", "dc-ir-1", 8080, "secret://ctunnel/key")
	f.Add("frp", 99, "", "", -1, "plaintext")
	f.Fuzz(func(t *testing.T, core string, methodID int, method, label string, port int, secretRef string) {
		cfg := Config{Core: core, MethodID: methodID, Method: method,
			EndpointLabel: label, Port: port, SecretRef: secretRef}
		errors := Validate(cfg) // must never panic
		if len(errors) == 0 {
			if _, known := MethodCounts[core]; !known {
				t.Fatalf("unknown core accepted: %q", core)
			}
			if secretRef != "" && !strings.HasPrefix(secretRef, "secret://") {
				t.Fatalf("bad secret_ref accepted: %q", secretRef)
			}
		}
	})
}
