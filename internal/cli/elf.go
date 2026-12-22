package cli

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/B1gCheater/shellcode-generator/internal/options"
	"github.com/B1gCheater/shellcode-generator/internal/pecheck"
	"github.com/B1gCheater/shellcode-lib-go/linux"
)

var elfMagic = [4]byte{0x7f, 'E', 'L', 'F'}

// isELF reports whether path begins with the ELF magic. An unreadable file
// returns false, so the PE path reports the read error as before.
func isELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic == elfMagic
}

func elfArchName(arch int) string {
	if arch == linux.ArchX86 {
		return "x86"
	}
	return "x64"
}

// elfOptionProblem refuses PE-only options on the ELF path. Only options the
// user supplied explicitly count; defaults are simply irrelevant.
func elfOptionProblem(opts options.Options) *pecheck.Error {
	notApplicable := func(name string) *pecheck.Error {
		return &pecheck.Error{Code: "option_not_applicable", Exit: 1,
			Message: "--" + name + " applies to PE payloads only"}
	}
	for _, name := range []string{"method", "params", "entry", "exit", "bypass", "entropy", "headers", "wide"} {
		if opts.Set[name] {
			return notApplicable(name)
		}
	}
	if opts.Arch == "dual" {
		return &pecheck.Error{Code: "arch_not_supported", Exit: 1,
			Message: "--arch dual is not supported for ELF payloads; use auto, x86 or x64"}
	}
	switch opts.Compress {
	case "none", "aplib":
	default:
		return &pecheck.Error{Code: "compress_not_supported", Exit: 1,
			Message: "--compress " + opts.Compress + " is not supported for ELF payloads; use none or aplib"}
	}
	return nil
}

// elfArchProblem checks an explicit --arch against the payload's class.
func elfArchProblem(arch string, payloadArch int) *pecheck.Error {
	switch arch {
	case "", "auto":
		return nil
	case "x86":
		if payloadArch != linux.ArchX86 {
			return &pecheck.Error{Code: "arch_mismatch", Exit: 3,
				Message: "the payload is x64 but --arch x86 was requested"}
		}
	case "x64":
		if payloadArch != linux.ArchX64 {
			return &pecheck.Error{Code: "arch_mismatch", Exit: 3,
				Message: "the payload is x86 but --arch x64 was requested"}
		}
	}
	return nil
}

func elfError(err error) *pecheck.Error {
	switch {
	case errors.Is(err, linux.ErrEmptyInput):
		return &pecheck.Error{Code: "input_empty", Exit: 2, Message: "the input file is empty"}
	case errors.Is(err, linux.ErrNotStaticPIE), errors.Is(err, linux.ErrUnsupportedTLS),
		errors.Is(err, linux.ErrUnsupportedReloc):
		return &pecheck.Error{Code: "payload_not_supported", Exit: 3, Message: err.Error()}
	case errors.Is(err, linux.ErrCompress):
		return &pecheck.Error{Code: "compress_failed", Exit: 4, Message: err.Error()}
	default:
		return &pecheck.Error{Code: "input_invalid", Exit: 2, Message: err.Error()}
	}
}

// readELFInput reads a local regular file with the same limits as the PE path.
func readELFInput(path string) ([]byte, string, *pecheck.Error) {
	if strings.Contains(path, "://") {
		return nil, path, &pecheck.Error{Code: "input_url", Exit: 2,
			Message: "input must be a local file path, not a URL"}
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, path, &pecheck.Error{Code: "input_path", Exit: 2,
			Message: "cannot resolve the input path"}
	}
	absolute = filepath.Clean(absolute)
	st, err := os.Stat(absolute)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, absolute, &pecheck.Error{Code: "input_not_found", Exit: 2,
				Message: "input file does not exist"}
		}
		return nil, absolute, &pecheck.Error{Code: "input_read", Exit: 2,
			Message: "cannot read the input file"}
	}
	if !st.Mode().IsRegular() {
		return nil, absolute, &pecheck.Error{Code: "input_not_regular", Exit: 2,
			Message: "input must be a regular file"}
	}
	if st.Size() > pecheck.MaxInputBytes {
		return nil, absolute, &pecheck.Error{Code: "input_too_large", Exit: 2,
			Message: "input exceeds the maximum file size (256 MiB)"}
	}
	data, err := os.ReadFile(absolute)
	if err != nil {
		return nil, absolute, &pecheck.Error{Code: "input_read", Exit: 2,
			Message: "cannot read the input file"}
	}
	return data, absolute, nil
}

// checkELF is the --check path for an ELF payload.
func checkELF(opts options.Options, report *Report, jsonMode bool, stdout, stderr io.Writer) int {
	data, input, problem := readELFInput(opts.Input)
	report.Input = stringPointer(input)
	if problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	n := int64(len(data))
	report.InputBytes = &n
	if problem := elfOptionProblem(opts); problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	info, err := linux.Inspect(data)
	if err != nil {
		report.Error = elfError(err)
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	if problem := elfArchProblem(opts.Arch, info.Arch); problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	report.ModuleType = stringPointer("exe")
	report.PayloadArch = stringPointer(elfArchName(info.Arch))
	report.LoaderArch = stringPointer(elfArchName(info.Arch))
	report.Status = "checked"
	return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
}

// generateELF builds Linux shellcode from an ELF payload and writes it.
func generateELF(opts options.Options, report *Report, jsonMode bool, stdout, stderr io.Writer) int {
	data, input, problem := readELFInput(opts.Input)
	report.Input = stringPointer(input)
	if problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	n := int64(len(data))
	report.InputBytes = &n
	if problem := elfOptionProblem(opts); problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	info, err := linux.Inspect(data)
	if err != nil {
		report.Error = elfError(err)
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	if problem := elfArchProblem(opts.Arch, info.Arch); problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}

	cfg := linux.Config{Payload: data, Daemon: opts.Daemon}
	if opts.Compress == "aplib" {
		cfg.Compress = linux.CompressAPLib
	}
	pic, err := linux.Build(cfg)
	if err != nil {
		report.Error = elfError(err)
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}

	target, problem := resolveOutput(opts, input)
	if problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}
	if problem := writeAtomic(target, pic); problem != nil {
		report.Error = problem
		return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
	}

	sum := sha256.Sum256(pic)
	outputBytes := int64(len(pic))
	output := target
	report.Status = "generated"
	report.ModuleType = stringPointer("exe")
	report.PayloadArch = stringPointer(elfArchName(info.Arch))
	report.LoaderArch = stringPointer(elfArchName(info.Arch))
	report.Compression = stringPointer(opts.Compress)
	report.Output = &output
	report.OutputBytes = &outputBytes
	report.SHA256 = stringPointer(fmt.Sprintf("%x", sum))
	report.Error = nil
	return emit(*report, jsonMode, opts.Quiet, stdout, stderr)
}
