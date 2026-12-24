package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	repository = "SagerNet/sing-box"
	baseURL    = "https://packages.sagernet.org/"
	outputPath = "build"
)

func main() {
	err := build(context.Background())
	if err != nil {
		log.Fatal(err)
	}
}

func build(ctx context.Context) error {
	stable, testing, err := fetchReleases(ctx)
	if err != nil {
		return E.Cause(err, "fetch releases")
	}
	signer, err := newSigner(os.Getenv("GPG_KEY"), os.Getenv("GPG_PASSPHRASE"))
	if err != nil {
		return E.Cause(err, "load signing key")
	}
	err = os.RemoveAll(outputPath)
	if err != nil {
		return err
	}
	err = os.CopyFS(outputPath, os.DirFS("static"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	err = buildAPT(ctx, []*Release{stable, testing}, signer, now)
	if err != nil {
		return E.Cause(err, "build APT repository")
	}
	err = buildRPM(ctx, []*Release{stable, testing}, signer, now)
	if err != nil {
		return E.Cause(err, "build RPM repository")
	}
	err = buildPacman(ctx, []*Release{stable, testing}, signer, now)
	if err != nil {
		return E.Cause(err, "build pacman repository")
	}
	for _, channel := range []struct {
		name      string
		directory string
		release   *Release
	}{
		{"stable", "ios", stable},
		{"testing", "ios/testing", latestRelease(stable, testing)},
	} {
		err = buildIOS(ctx, channel.release, channel.name, channel.directory, now)
		if err != nil {
			return E.Cause(err, "build iOS repository")
		}
		err = writeJSON(filepath.Join("releases", channel.name+".json"), channel.release)
		if err != nil {
			return E.Cause(err, "write release metadata")
		}
	}
	return nil
}

func isLinuxPackage(name string, extension string) bool {
	return (strings.HasPrefix(name, "sing-box_") && strings.Contains(name, "_linux_") || strings.HasPrefix(name, "SFL-")) &&
		strings.HasSuffix(name, extension)
}

// Prereleases up to 1.15.0-beta.5 were packaged under the stable names.
func isPublished(release *Release, packageName string) bool {
	return !release.Prerelease || packageName != "sing-box" && packageName != "sfl"
}

func writeFile(name string, content []byte) error {
	name = filepath.Join(outputPath, name)
	err := os.MkdirAll(filepath.Dir(name), 0o755)
	if err != nil {
		return err
	}
	return os.WriteFile(name, content, 0o644)
}
