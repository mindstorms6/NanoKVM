package application

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the same manifest, checksum and extraction checks as a device,
// without installing the package or stopping services on the test host.
func TestReleasePackage(t *testing.T) {
	dir := os.Getenv("NANOKVM_RELEASE_DIR")
	if dir == "" {
		t.Skip("set NANOKVM_RELEASE_DIR to the assembled release directory")
	}
	body, err := os.ReadFile(filepath.Join(dir, "latest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var latest Latest
	if err := json.Unmarshal(body, &latest); err != nil {
		t.Fatal(err)
	}
	if err := validateLatest(&latest); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, latest.Name)
	stat, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDownloadedSize(&latest, uint64(stat.Size())); err != nil {
		t.Fatal(err)
	}
	if err := checksum(archive, latest.Sha512); err != nil {
		t.Fatal(err)
	}
	root := strings.TrimSuffix(latest.Name, ".tar.gz")
	info, err := inspectUpdateArchive(archive, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExpandedSize(&latest, info.expandedBytes); err != nil {
		t.Fatal(err)
	}
	extracted, err := extractUpdateArchive(archive, t.TempDir(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedPackage(extracted, latest.Version); err != nil {
		t.Fatal(err)
	}
}
