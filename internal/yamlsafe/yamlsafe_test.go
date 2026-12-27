package yamlsafe

import (
	"errors"
	"io"
	"testing"
)

type doc struct {
	A string `yaml:"a"`
}

// panicInput makes yaml.v3 v3.0.1 panic with "hash of unhashable type".
const panicInput = "<<:\n? 0:"

func TestPanicBecomesError(t *testing.T) {
	for name, decode := range map[string]func([]byte, any) error{
		"Unmarshal":       Unmarshal,
		"UnmarshalStrict": UnmarshalStrict,
	} {
		t.Run(name, func(t *testing.T) {
			var d doc
			if err := decode([]byte(panicInput), &d); err == nil {
				t.Fatal("got nil, want an error")
			}
			if err := decode([]byte("a: x\n"), &d); err != nil || d.A != "x" {
				t.Fatalf("valid input: got %+v, %v", d, err)
			}
		})
	}
}

func TestStrictness(t *testing.T) {
	var d doc
	if err := Unmarshal([]byte("b: x\n"), &d); err != nil {
		t.Errorf("Unmarshal rejected an unknown field: %v", err)
	}
	if err := UnmarshalStrict([]byte("b: x\n"), &d); err == nil {
		t.Error("UnmarshalStrict accepted an unknown field")
	}
	if err := UnmarshalStrict(nil, &d); !errors.Is(err, io.EOF) {
		t.Errorf("UnmarshalStrict on empty input = %v, want io.EOF", err)
	}
}
