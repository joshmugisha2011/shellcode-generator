package cli

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// syntheticELF64 builds a minimal ELF64 static PIE: one PT_LOAD covering the
// file, a PT_DYNAMIC with a single DT_NULL entry, and optional extra segments.
func syntheticELF64(extraProgs ...uint32) []byte {
	const (
		phoff   = 64
		dynOff  = 0x400
		fileLen = 0x800
	)
	progs := []struct {
		typ   uint32
		off   uint64
		size  uint64
		flags uint32
	}{
		{1 /* PT_LOAD */, 0, fileLen, 7},
		{2 /* PT_DYNAMIC */, dynOff, 16, 6},
	}
	for _, typ := range extraProgs {
		progs = append(progs, struct {
			typ   uint32
			off   uint64
			size  uint64
			flags uint32
		}{typ, 0x300, 16, 4})
	}

	d := make([]byte, fileLen)
	copy(d, []byte{0x7F, 'E', 'L', 'F', 2, 1, 1})
	le := binary.LittleEndian
	le.PutUint16(d[16:], 3)      // ET_DYN
	le.PutUint16(d[18:], 62)     // EM_X86_64
	le.PutUint32(d[20:], 1)      // version
	le.PutUint64(d[24:], 0x1000) // e_entry
	le.PutUint64(d[32:], phoff)
	le.PutUint16(d[52:], 64) // e_ehsize
	le.PutUint16(d[54:], 56) // e_phentsize
	le.PutUint16(d[56:], uint16(len(progs)))
	for i, p := range progs {
		o := phoff + i*56
		le.PutUint32(d[o:], p.typ)
		le.PutUint32(d[o+4:], p.flags)
		le.PutUint64(d[o+8:], p.off)
		le.PutUint64(d[o+16:], p.off)
		le.PutUint64(d[o+24:], p.off)
		le.PutUint64(d[o+32:], p.size)
		le.PutUint64(d[o+40:], p.size)
		le.PutUint64(d[o+48:], 0x1000)
	}
	return d
}

func writeELF(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "payload.elf")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestELFCheckAndGenerate(t *testing.T) {
	input := writeELF(t, syntheticELF64())

	code, out, errOut := run(t, "-i", input, "--check")
	if code != 0 || errOut != "" {
		t.Fatalf("check: code=%d out=%q err=%q", code, out, errOut)
	}
	if !containsAll(out, "Module: exe", "x64") {
		t.Errorf("check output = %q", out)
	}

	output := filepath.Join(t.TempDir(), "out.bin")
	code, out, errOut = run(t, "-i", input, "-o", output, "-z", "aplib")
	if code != 0 || errOut != "" {
		t.Fatalf("generate: code=%d out=%q err=%q", code, out, errOut)
	}
	data, err := os.ReadFile(output)
	if err != nil || len(data) == 0 || data[0] != 0xE8 {
		t.Fatalf("output: %v len=%d", err, len(data))
	}
}

func TestELFRejectsPEOnlyOptions(t *testing.T) {
	input := writeELF(t, syntheticELF64())
	for _, args := range [][]string{
		{"-i", input, "-o", filepath.Join(t.TempDir(), "x.bin"), "--method", "RunIt"},
		{"-i", input, "-o", filepath.Join(t.TempDir(), "x.bin"), "--entry", "direct"},
		{"-i", input, "-o", filepath.Join(t.TempDir(), "x.bin"), "--arch", "dual"},
		{"-i", input, "-o", filepath.Join(t.TempDir(), "x.bin"), "-z", "lznt1"},
		{"-i", input, "-o", filepath.Join(t.TempDir(), "x.bin"), "--daemon", "--arch", "x86"},
	} {
		code, _, errOut := run(t, args...)
		if code == 0 || errOut == "" {
			t.Errorf("%v: code=%d err=%q, want a refusal", args, code, errOut)
		}
	}
}

func TestELFRejectsTLS(t *testing.T) {
	input := writeELF(t, syntheticELF64(7 /* PT_TLS */))
	code, _, errOut := run(t, "-i", input, "-o", filepath.Join(t.TempDir(), "x.bin"))
	if code != 3 || errOut == "" {
		t.Fatalf("code=%d err=%q, want exit 3", code, errOut)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		found := false
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
