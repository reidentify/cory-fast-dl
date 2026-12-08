// Package verifier implements single-pass cryptographic digest verification, multi-format
// checksum manifest parsing, and anti-poisoning file quarantine with forensic reporting.
package verifier

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/reidentify/cory-fast-dl/pkg/types"
)

const verifyBufferSize = 64 * 1024 // 64 KiB streaming chunk size

type candidateMatch struct {
	algo      types.HashAlgo
	digestHex string
	exactPath bool
}

// ParseChecksumManifest extracts a matching digest for targetFileName from common checksum
// manifest formats:
//   - GNU coreutils: "<hex>  <file>" or "<hex> *<file>"
//   - GoReleaser / whitespace-separated: "<hex> <file>"
//   - BSD tag format: "SHA256 (<file>) = <hex>", "SHA512 (<file>) = <hex>", "MD5 (<file>) = <hex>"
//   - Single-file sidecar (.sha256 / .sha512 / .md5): bare "<hex>" or "<algo>:<hex>" without filename
//   - GPG clearsigned manifests (ignores PGP armor headers and signature blocks)
//
// Note: TrustedOrigin and SourceURL must be populated by the caller according to provenance.
func ParseChecksumManifest(content string, targetFileName string) (*types.ChecksumSpec, bool) {
	targetClean := normalizeManifestPath(targetFileName)
	targetBase := path.Base(targetClean)
	if targetBase == "." || targetBase == "/" {
		targetBase = ""
	}

	var matches []candidateMatch
	var bareDigests []candidateMatch
	namedEntries := 0
	inPGPSignature := false

	scanner := bufio.NewScanner(strings.NewReader(content))
	// Allow long lines up to 256 KiB.
	scanner.Buffer(make([]byte, 4096), 256*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "-----BEGIN PGP SIGNATURE-----") {
			inPGPSignature = true
			continue
		}
		if strings.HasPrefix(line, "-----END PGP SIGNATURE-----") {
			inPGPSignature = false
			continue
		}
		if inPGPSignature || strings.HasPrefix(line, "-----BEGIN PGP ") || strings.HasPrefix(strings.ToLower(line), "hash:") {
			continue
		}

		// 1. BSD-style format: "SHA256 (filename) = <hex>" or "SHA-256 (filename) = <hex>"
		if algo, file, digest, ok := parseBSDLine(line); ok {
			namedEntries++
			if exact, matched := matchFileName(file, targetClean, targetBase); matched {
				matches = append(matches, candidateMatch{algo: algo, digestHex: digest, exactPath: exact})
			}
			continue
		}

		// 2. GNU / GoReleaser format: "<hex_or_algo:hex> [ |*]<filename>"
		if algo, file, digest, hasFile, ok := parseGNUOrBareLine(line); ok {
			if hasFile {
				namedEntries++
				if exact, matched := matchFileName(file, targetClean, targetBase); matched {
					matches = append(matches, candidateMatch{algo: algo, digestHex: digest, exactPath: exact})
				}
			} else {
				bareDigests = append(bareDigests, candidateMatch{algo: algo, digestHex: digest, exactPath: true})
			}
		}
	}

	// Prefer exact path match, then basename match; prefer stronger algorithms (SHA-512 / SHA-256 over MD5).
	if len(matches) > 0 {
		best := pickBestCandidate(matches)
		return &types.ChecksumSpec{
			Algo:        best.algo,
			ExpectedHex: best.digestHex,
		}, true
	}

	// Accept a bare single-digest sidecar ONLY when the manifest contained no named entries for other files.
	if namedEntries == 0 && len(bareDigests) == 1 {
		b := bareDigests[0]
		return &types.ChecksumSpec{
			Algo:        b.algo,
			ExpectedHex: b.digestHex,
		}, true
	}

	return nil, false
}

func pickBestCandidate(candidates []candidateMatch) candidateMatch {
	best := candidates[0]
	for _, c := range candidates[1:] {
		if c.exactPath && !best.exactPath {
			best = c
			continue
		}
		if c.exactPath == best.exactPath && algoStrength(c.algo) > algoStrength(best.algo) {
			best = c
		}
	}
	return best
}

func algoStrength(a types.HashAlgo) int {
	switch a {
	case types.HashSHA256:
		return 3 // Primary canonical anchor
	case types.HashSHA512:
		return 2
	case types.HashMD5:
		return 1
	default:
		return 0
	}
}

func parseBSDLine(line string) (types.HashAlgo, string, string, bool) {
	eqIdx := strings.LastIndexByte(line, '=')
	if eqIdx <= 0 {
		return "", "", "", false
	}
	left := strings.TrimSpace(line[:eqIdx])
	right := strings.ToLower(strings.TrimSpace(line[eqIdx+1:]))

	openParen := strings.IndexByte(left, '(')
	closeParen := strings.LastIndexByte(left, ')')
	if openParen <= 0 || closeParen <= openParen+1 || closeParen != len(left)-1 {
		return "", "", "", false
	}

	rawTag := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(left[:openParen]), "-", ""))
	var algo types.HashAlgo
	switch rawTag {
	case "SHA256":
		algo = types.HashSHA256
	case "SHA512":
		algo = types.HashSHA512
	case "MD5":
		algo = types.HashMD5
	default:
		return "", "", "", false
	}

	if !isValidHexForAlgo(algo, right) {
		return "", "", "", false
	}
	fileName := strings.TrimSpace(left[openParen+1 : closeParen])
	return algo, fileName, right, true
}

func parseGNUOrBareLine(line string) (algo types.HashAlgo, file string, digest string, hasFile bool, ok bool) {
	// Split first whitespace token from optional remainder.
	splitIdx := strings.IndexAny(line, " \t")
	firstToken := line
	rest := ""
	if splitIdx >= 0 {
		firstToken = line[:splitIdx]
		rest = strings.TrimLeft(line[splitIdx:], " \t")
	}

	spec, err := types.ParseChecksumFlag(firstToken)
	if err != nil {
		return "", "", "", false, false
	}

	if rest == "" {
		return spec.Algo, "", spec.NormalizedHex(), false, true
	}

	// GNU binary indicator '*' prefix (e.g. "<hex> *app.apk").
	if strings.HasPrefix(rest, "*") && len(rest) > 1 {
		rest = rest[1:]
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return spec.Algo, "", spec.NormalizedHex(), false, true
	}
	return spec.Algo, rest, spec.NormalizedHex(), true, true
}

func isValidHexForAlgo(algo types.HashAlgo, digest string) bool {
	wantLen := 0
	switch algo {
	case types.HashSHA256:
		wantLen = 64
	case types.HashSHA512:
		wantLen = 128
	case types.HashMD5:
		wantLen = 32
	default:
		return false
	}
	if len(digest) != wantLen {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func normalizeManifestPath(p string) string {
	cleaned := strings.TrimSpace(p)
	cleaned = strings.Trim(cleaned, `"'`)
	cleaned = strings.ReplaceAll(cleaned, `\`, `/`)
	cleaned = strings.TrimPrefix(cleaned, "./")
	cleaned = strings.TrimPrefix(cleaned, "/")
	return cleaned
}

func matchFileName(manifestFile, targetClean, targetBase string) (exact bool, matched bool) {
	mClean := normalizeManifestPath(manifestFile)
	if mClean == "" || targetBase == "" {
		return false, false
	}
	if mClean == targetClean {
		return true, true
	}
	if path.Base(mClean) == targetBase {
		return false, true
	}
	return false, false
}

// VerifyFile performs a single-pass streaming scan over filePath, simultaneously computing
// ActualSHA256 and expected.Algo (via io.MultiWriter when expected.Algo is sha512 or md5)
// with zero extra disk I/O.
//
// Security policy:
//   - When expected == nil || !expected.IsTrusted():
//     returns types.ErrMissingTrustedChecksum if !allowUnverified;
//     returns Passed=true, UnverifiedAllowed=true if allowUnverified.
//   - When expected is trusted and does not match the file's digest:
//     returns Passed=false and types.ErrHashMismatch.
func VerifyFile(ctx context.Context, filePath string, expected *types.ChecksumSpec, allowUnverified bool) (*types.VerifyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("verifier: open %q: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	trusted := expected != nil && expected.IsTrusted()

	sha256H := sha256.New()
	writers := []io.Writer{sha256H}

	var altH hash.Hash
	if trusted {
		switch expected.Algo {
		case types.HashSHA256:
			// Already computed by sha256H.
		case types.HashSHA512:
			altH = sha512.New()
			writers = append(writers, altH)
		case types.HashMD5:
			altH = md5.New()
			writers = append(writers, altH)
		default:
			return nil, fmt.Errorf("verifier: unsupported hash algorithm %q", expected.Algo)
		}
	}

	mw := io.MultiWriter(writers...)
	buf := make([]byte, verifyBufferSize)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			if _, wErr := mw.Write(buf[:n]); wErr != nil {
				return nil, fmt.Errorf("verifier: hash write: %w", wErr)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, fmt.Errorf("verifier: read %q: %w", filePath, readErr)
		}
	}

	actualSHA256 := hex.EncodeToString(sha256H.Sum(nil))

	if !trusted {
		if !allowUnverified {
			return &types.VerifyResult{
				Passed:       false,
				ActualSHA256: actualSHA256,
			}, types.ErrMissingTrustedChecksum
		}
		return &types.VerifyResult{
			Passed:            true,
			ActualSHA256:      actualSHA256,
			UnverifiedAllowed: true,
		}, nil
	}

	wantHex := expected.NormalizedHex()
	actualHex := actualSHA256
	if altH != nil {
		actualHex = hex.EncodeToString(altH.Sum(nil))
	}

	verifiedSource := strings.TrimSpace(expected.SourceURL)
	if verifiedSource == "" {
		if expected.FromFlag {
			verifiedSource = "user-flag"
		} else {
			verifiedSource = "trusted-origin"
		}
	} else {
		verifiedSource = types.RedactURL(verifiedSource)
	}

	matched := subtle.ConstantTimeCompare([]byte(actualHex), []byte(wantHex)) == 1
	res := &types.VerifyResult{
		Passed:         matched,
		Algo:           expected.Algo,
		ExpectedHex:    wantHex,
		ActualHex:      actualHex,
		ActualSHA256:   actualSHA256,
		VerifiedSource: verifiedSource,
	}
	if !matched {
		return res, fmt.Errorf("%w: expected %s:%s, got %s", types.ErrHashMismatch, expected.Algo, wantHex, actualHex)
	}
	return res, nil
}

// QuarantineBadFile enforces anti-poisoning disposition on a hash-mismatched .part payload:
//   - types.QuarantineDelete: immediately deletes partPath (and any sidecar .meta.json).
//   - types.QuarantineIsolate (default): creates destDir/.cory-quarantine/ (mode 0700), moves
//     partPath to <fileName>.quarantined.<unix_nano>.bad with read-only non-executable mode 0400,
//     and writes a redacted companion .forensics.json report (mode 0600).
func QuarantineBadFile(
	partPath string,
	destDir string,
	fileName string,
	policy types.QuarantinePolicy,
	forensics types.QuarantineForensics,
) (quarantinedPath string, forensicsPath string, err error) {
	if strings.TrimSpace(partPath) == "" {
		return "", "", errors.New("verifier: empty partPath for quarantine")
	}

	// Always clean up any companion .meta.json sidecar alongside partPath.
	_ = os.Remove(partPath + ".meta.json")

	if policy == types.QuarantineDelete {
		if rmErr := os.Remove(partPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return "", "", fmt.Errorf("verifier: delete bad part file %q: %w", partPath, rmErr)
		}
		return "", "", nil
	}

	// Default fail-safe disposition: QuarantineIsolate.
	if strings.TrimSpace(destDir) == "" {
		destDir = filepath.Dir(partPath)
	}
	safeName := filepath.Base(strings.ReplaceAll(strings.TrimSpace(fileName), `\`, `/`))
	if safeName == "" || safeName == "." || safeName == ".." || safeName == "/" || safeName == string(filepath.Separator) {
		safeName = strings.TrimSuffix(filepath.Base(partPath), ".part")
		if safeName == "" || safeName == "." || safeName == ".." {
			safeName = "payload"
		}
	}

	qDir := filepath.Join(destDir, types.QuarantineDirName)
	if err := os.MkdirAll(qDir, 0o700); err != nil {
		return "", "", fmt.Errorf("verifier: create quarantine directory %q: %w", qDir, err)
	}
	// Explicitly enforce 0700 regardless of process umask.
	_ = os.Chmod(qDir, 0o700)

	nano := time.Now().UTC().UnixNano()
	prefix := fmt.Sprintf("%s.quarantined.%d", safeName, nano)
	quarantinedPath = filepath.Join(qDir, prefix+".bad")
	forensicsPath = filepath.Join(qDir, prefix+".forensics.json")

	if err := moveFile(partPath, quarantinedPath); err != nil {
		return "", "", fmt.Errorf("verifier: isolate %q to %q: %w", partPath, quarantinedPath, err)
	}
	if err := os.Chmod(quarantinedPath, 0o400); err != nil {
		return quarantinedPath, "", fmt.Errorf("verifier: chmod 0400 %q: %w", quarantinedPath, err)
	}

	if forensics.IncidentAt.IsZero() {
		forensics.IncidentAt = time.Now().UTC()
	}
	if forensics.FileName == "" {
		forensics.FileName = safeName
	}
	if forensics.BytesReceived <= 0 {
		if st, statErr := os.Stat(quarantinedPath); statErr == nil {
			forensics.BytesReceived = st.Size()
		}
	}
	// Scrub all URLs and route credentials before writing forensic evidence to disk.
	forensics.OriginURL = types.RedactURL(forensics.OriginURL)
	forensics.DownloadURL = types.RedactURL(forensics.DownloadURL)
	forensics.Route = forensics.Route.Redacted()
	forensics.ChecksumOrigin = types.RedactURL(forensics.ChecksumOrigin)
	forensics.QuarantinedPath = quarantinedPath

	forensicsJSON, err := json.MarshalIndent(forensics, "", "  ")
	if err != nil {
		return quarantinedPath, "", fmt.Errorf("verifier: marshal forensics report: %w", err)
	}
	forensicsJSON = append(forensicsJSON, '\n')

	if err := os.WriteFile(forensicsPath, forensicsJSON, 0o600); err != nil {
		return quarantinedPath, "", fmt.Errorf("verifier: write forensics report %q: %w", forensicsPath, err)
	}
	_ = os.Chmod(forensicsPath, 0o600)

	return quarantinedPath, forensicsPath, nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Cross-filesystem fallback: copy then unlink source.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	_ = in.Close()
	return os.Remove(src)
}
