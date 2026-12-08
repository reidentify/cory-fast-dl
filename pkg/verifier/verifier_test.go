package verifier_test

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/reidentify/cory-fast-dl/pkg/types"
	"github.com/reidentify/cory-fast-dl/pkg/verifier"
)

func TestParseChecksumManifest_MultiFormat(t *testing.T) {
	t.Parallel()

	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("b", 64)
	sum512 := strings.Repeat("c", 128)
	sumMD5 := strings.Repeat("d", 32)

	cases := []struct {
		name       string
		manifest   string
		target     string
		wantOK     bool
		wantAlgo   types.HashAlgo
		wantDigest string
	}{
		{
			name:       "GNU sha256sum two spaces",
			manifest:   fmt.Sprintf("%s  other.tar.gz\n%s  cory-linux-amd64.tar.gz\n", sumA, sumB),
			target:     "cory-linux-amd64.tar.gz",
			wantOK:     true,
			wantAlgo:   types.HashSHA256,
			wantDigest: sumB,
		},
		{
			name:       "GNU binary mode asterisk with subdirectory",
			manifest:   fmt.Sprintf("%s *./dist/app_v1.apk\n", sumB),
			target:     "app_v1.apk",
			wantOK:     true,
			wantAlgo:   types.HashSHA256,
			wantDigest: sumB,
		},
		{
			name:       "GoReleaser checksums.txt with comments",
			manifest:   fmt.Sprintf("# GoReleaser checksums\n%s cory_1.0.0_darwin_arm64.dmg\n", sumA),
			target:     "cory_1.0.0_darwin_arm64.dmg",
			wantOK:     true,
			wantAlgo:   types.HashSHA256,
			wantDigest: sumA,
		},
		{
			name:       "BSD SHA256 tag format",
			manifest:   fmt.Sprintf("SHA256 (cory-installer.msi) = %s\n", strings.ToUpper(sumB)),
			target:     "cory-installer.msi",
			wantOK:     true,
			wantAlgo:   types.HashSHA256,
			wantDigest: sumB,
		},
		{
			name:       "BSD SHA512 tag format",
			manifest:   fmt.Sprintf("SHA512 (model.safetensors) = %s\n", sum512),
			target:     "model.safetensors",
			wantOK:     true,
			wantAlgo:   types.HashSHA512,
			wantDigest: sum512,
		},
		{
			name:       "BSD MD5 tag format",
			manifest:   fmt.Sprintf("MD5 (legacy.zip) = %s\n", sumMD5),
			target:     "legacy.zip",
			wantOK:     true,
			wantAlgo:   types.HashMD5,
			wantDigest: sumMD5,
		},
		{
			name:       "Single-line bare hex .sha256 sidecar",
			manifest:   sumA + "\n",
			target:     "anything.apk",
			wantOK:     true,
			wantAlgo:   types.HashSHA256,
			wantDigest: sumA,
		},
		{
			name: "GPG clearsigned SHA256SUMS",
			manifest: fmt.Sprintf(`-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

%s  signed-app.deb
-----BEGIN PGP SIGNATURE-----
iQIzBAEBCAAdFiEEexample==
-----END PGP SIGNATURE-----`, sumB),
			target:     "signed-app.deb",
			wantOK:     true,
			wantAlgo:   types.HashSHA256,
			wantDigest: sumB,
		},
		{
			name:     "Named manifest without target file must NOT false-match",
			manifest: fmt.Sprintf("%s  different-file.apk\n", sumA),
			target:   "wanted-file.apk",
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, ok := verifier.ParseChecksumManifest(tc.manifest, tc.target)
			if ok != tc.wantOK {
				t.Fatalf("got ok=%v, want %v (spec=%+v)", ok, tc.wantOK, spec)
			}
			if !tc.wantOK {
				return
			}
			if spec.Algo != tc.wantAlgo {
				t.Fatalf("got algo=%q, want %q", spec.Algo, tc.wantAlgo)
			}
			if spec.NormalizedHex() != tc.wantDigest {
				t.Fatalf("got digest=%q, want %q", spec.NormalizedHex(), tc.wantDigest)
			}
		})
	}
}

func TestVerifyFile_AlgorithmsAndTrustGates(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "payload.bin")
	content := []byte("cory-fast-dl cryptographic verification payload 2026")
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	s256 := sha256.Sum256(content)
	hex256 := hex.EncodeToString(s256[:])
	s512 := sha512.Sum512(content)
	hex512 := hex.EncodeToString(s512[:])
	m5 := md5.Sum(content)
	hexMD5 := hex.EncodeToString(m5[:])

	ctx := context.Background()

	// 1. SHA-256 pass
	res, err := verifier.VerifyFile(ctx, filePath, &types.ChecksumSpec{
		Algo:          types.HashSHA256,
		ExpectedHex:   hex256,
		TrustedOrigin: true,
		SourceURL:     "https://api.github.com/repos/cory/app/releases/latest",
	}, false)
	if err != nil || !res.Passed || res.ActualSHA256 != hex256 {
		t.Fatalf("SHA-256 verify failed: res=%+v, err=%v", res, err)
	}

	// 2. SHA-512 single-pass MultiWriter (must simultaneously populate ActualSHA256 and ActualHex=SHA512!)
	res512, err := verifier.VerifyFile(ctx, filePath, &types.ChecksumSpec{
		Algo:        types.HashSHA512,
		ExpectedHex: hex512,
		FromFlag:    true,
	}, false)
	if err != nil || !res512.Passed {
		t.Fatalf("SHA-512 verify failed: res=%+v, err=%v", res512, err)
	}
	if res512.ActualHex != hex512 || res512.ActualSHA256 != hex256 {
		t.Fatalf("expected simultaneous SHA512 (%s) and SHA256 (%s), got %+v", hex512, hex256, res512)
	}

	// 3. MD5 single-pass MultiWriter
	resMD5, err := verifier.VerifyFile(ctx, filePath, &types.ChecksumSpec{
		Algo:        types.HashMD5,
		ExpectedHex: hexMD5,
		FromFlag:    true,
	}, false)
	if err != nil || !resMD5.Passed || resMD5.ActualHex != hexMD5 || resMD5.ActualSHA256 != hex256 {
		t.Fatalf("MD5 verify failed: res=%+v, err=%v", resMD5, err)
	}

	// 4. Hash mismatch -> ErrHashMismatch
	badRes, err := verifier.VerifyFile(ctx, filePath, &types.ChecksumSpec{
		Algo:          types.HashSHA256,
		ExpectedHex:   strings.Repeat("0", 64),
		TrustedOrigin: true,
	}, false)
	if !errors.Is(err, types.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}
	if badRes == nil || badRes.Passed {
		t.Fatalf("expected Passed=false on mismatch, got %+v", badRes)
	}

	// 5. Untrusted mirror checksum (TrustedOrigin=false, FromFlag=false) with allowUnverified=false -> ErrMissingTrustedChecksum
	_, err = verifier.VerifyFile(ctx, filePath, &types.ChecksumSpec{
		Algo:          types.HashSHA256,
		ExpectedHex:   hex256,
		TrustedOrigin: false,
		FromFlag:      false,
	}, false)
	if !errors.Is(err, types.ErrMissingTrustedChecksum) {
		t.Fatalf("expected ErrMissingTrustedChecksum for untrusted spec, got %v", err)
	}

	// 6. Nil checksum with allowUnverified=true -> Passed=true, UnverifiedAllowed=true
	unvRes, err := verifier.VerifyFile(ctx, filePath, nil, true)
	if err != nil || !unvRes.Passed || !unvRes.UnverifiedAllowed || unvRes.ActualSHA256 != hex256 {
		t.Fatalf("allowUnverified=true failed: res=%+v, err=%v", unvRes, err)
	}
}

func TestQuarantineBadFile_IsolatePermissionsRedactionAndDelete(t *testing.T) {
	t.Parallel()

	// Case 1: QuarantineIsolate
	dir1 := t.TempDir()
	part1 := filepath.Join(dir1, "installer.apk.part")
	meta1 := part1 + ".meta.json"
	if err := os.WriteFile(part1, []byte("poisoned-apk-bytes"), 0o755); err != nil {
		t.Fatalf("write part1: %v", err)
	}
	if err := os.WriteFile(meta1, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write meta1: %v", err)
	}

	secretPass := "UltraSecretProxyPass777"
	forensics := types.QuarantineForensics{
		FileName:    "installer.apk",
		OriginURL:   "https://github.com/cory/app/releases/download/v1/installer.apk?token=" + secretPass,
		DownloadURL: "https://mirror.example.com/installer.apk?api_key=" + secretPass,
		Route: types.RouteConfig{
			ID:       "proxy",
			Name:     "User SOCKS5",
			Kind:     types.RouteProxy,
			ProxyURL: "socks5://cory:" + secretPass + "@127.0.0.1:1080",
		},
		Algo:         types.HashSHA256,
		ExpectedHex:  strings.Repeat("1", 64),
		ActualHex:    strings.Repeat("2", 64),
		ActualSHA256: strings.Repeat("2", 64),
	}

	qPath, fPath, err := verifier.QuarantineBadFile(part1, dir1, "installer.apk", types.QuarantineIsolate, forensics)
	if err != nil {
		t.Fatalf("QuarantineBadFile isolate: %v", err)
	}

	if _, err := os.Stat(part1); !os.IsNotExist(err) {
		t.Fatal("expected original .part file to be moved out of staging path")
	}
	if _, err := os.Stat(meta1); !os.IsNotExist(err) {
		t.Fatal("expected sidecar .part.meta.json to be removed")
	}

	qDirInfo, err := os.Stat(filepath.Join(dir1, types.QuarantineDirName))
	if err != nil {
		t.Fatalf("stat quarantine dir: %v", err)
	}
	if runtime.GOOS != "windows" && qDirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected quarantine dir mode 0700, got %04o", qDirInfo.Mode().Perm())
	}

	badInfo, err := os.Stat(qPath)
	if err != nil {
		t.Fatalf("stat quarantined bad file: %v", err)
	}
	if runtime.GOOS == "windows" {
		if badInfo.Mode().Perm()&0o222 != 0 {
			t.Fatalf("expected quarantined payload to be read-only on Windows, got %04o", badInfo.Mode().Perm())
		}
	} else if badInfo.Mode().Perm() != 0o400 {
		t.Fatalf("expected quarantined payload mode 0400, got %04o", badInfo.Mode().Perm())
	}

	fInfo, err := os.Stat(fPath)
	if err != nil {
		t.Fatalf("stat forensics json: %v", err)
	}
	if runtime.GOOS != "windows" && fInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected forensics report mode 0600, got %04o", fInfo.Mode().Perm())
	}

	fRaw, err := os.ReadFile(fPath)
	if err != nil {
		t.Fatalf("read forensics json: %v", err)
	}
	if strings.Contains(string(fRaw), secretPass) {
		t.Fatalf("forensics JSON leaked secret credential: %s", string(fRaw))
	}
	var parsed types.QuarantineForensics
	if err := json.Unmarshal(fRaw, &parsed); err != nil {
		t.Fatalf("unmarshal forensics json: %v", err)
	}
	if parsed.QuarantinedPath != qPath {
		t.Fatalf("expected QuarantinedPath=%q, got %q", qPath, parsed.QuarantinedPath)
	}

	// Case 2: QuarantineDelete
	dir2 := t.TempDir()
	part2 := filepath.Join(dir2, "bad.exe.part")
	if err := os.WriteFile(part2, []byte("bad"), 0o600); err != nil {
		t.Fatalf("write part2: %v", err)
	}
	q2, f2, err := verifier.QuarantineBadFile(part2, dir2, "bad.exe", types.QuarantineDelete, forensics)
	if err != nil || q2 != "" || f2 != "" {
		t.Fatalf("QuarantineDelete unexpected result: q=%q f=%q err=%v", q2, f2, err)
	}
	if _, err := os.Stat(part2); !os.IsNotExist(err) {
		t.Fatal("expected part2 to be deleted")
	}
}
