package pedigree

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunnerFractionalDigits(t *testing.T) {
	const id = "valid-3-hop"
	const instant = "2026-10-18T08:00:15"
	caseJSON := string(readFile(t, filepath.Join(vectorDir, id+".json")))
	pins, _, err := readPinned(vectorDir)
	if err != nil {
		t.Fatal(err)
	}
	const at = `"at": "` + instant + `Z"`
	const validAt = `"valid_at": "` + instant + `Z"`
	const args = `"args": {`
	const tenZeros = instant + `.0000000000Z"`
	for _, tc := range []struct {
		name, at, validAt, errorField, args string
	}{
		{"at ten digits", `"at": "` + instant + `.0000000001Z"`, validAt, "at", args},
		{"at ten zeros", `"at": "` + tenZeros, validAt, "at", args},
		{"consent ten digits", at, `"valid_at": "` + instant + `.0000000001Z"`, "consent[0].valid_at", args},
		{"both nine digits", `"at": "` + instant + `.123456789Z"`, `"valid_at": "` + instant + `.123456789Z"`, "", args},
		{"at over limit before valid at", `"at": "` + tenZeros + `, ` + at, validAt, "at", args},
		{"at over limit after valid at", at + `, "at": "` + tenZeros, validAt, "at", args},
		{"valid_at over limit before valid valid_at", at, `"valid_at": "` + tenZeros + `, ` + validAt, "consent[0].valid_at", args},
		{"consent over limit before valid consent", at, `"valid_at": "` + tenZeros + `}], "consent": [{` + validAt, "consent[0].valid_at", args},
		{"at over limit in other case before valid at", `"AT": "` + tenZeros + `, ` + at, validAt, "at", args},
		{"repeated at within limit", `"at": "` + instant + `.123456789Z", ` + at, validAt, "", args},
		{"large number before args", at, validAt, "", `"args": {"max_records": 1e400}, ` + args},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, contents := range map[string]any{
				"manifest.json": object{},
				"expected.json": object{"cases": pins[id]},
			} {
				if _, err := writeVector(filepath.Join(dir, name), contents); err != nil {
					t.Fatal(err)
				}
			}
			replacer := strings.NewReplacer(at, tc.at, validAt, tc.validAt, args, tc.args)
			if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(replacer.Replace(caseJSON)), 0o644); err != nil {
				t.Fatal(err)
			}
			err := RunVectors(dir, io.Discard)
			if tc.errorField == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			want := id + ": " + tc.errorField + " has more than 9 fractional-second digits"
			if err == nil || err.Error() != want {
				t.Fatalf("RunVectors error = %v, want %q", err, want)
			}
		})
	}
}

func TestFractionalDigitsScanDepth(t *testing.T) {
	const id = "depth-case"
	const depthError = id + ": JSON nesting exceeds depth limit of 64"
	for _, tc := range []struct {
		name  string
		depth int
		want  string
	}{
		{"at limit", 64, ""},
		{"above limit", 65, depthError},
		{"very deep", 100000, depthError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := `{"nested":` + strings.Repeat("[", tc.depth-1) + "0" +
				strings.Repeat("]", tc.depth-1) + "}"
			var got string
			if err := checkFractionalDigits(id, []byte(data)); err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Fatalf("checkFractionalDigits error = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPublishedVectorsFractionalDigits(t *testing.T) {
	if err := RunVectors(vectorDir, io.Discard); err != nil {
		t.Fatal(err)
	}
}
