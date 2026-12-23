package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
)

func buildAPT(ctx context.Context, releases []*Release, signer *signer, now time.Time) error {
	packages := make(map[string]*bytes.Buffer)
	for _, release := range releases {
		assets, controls, err := readAssets(ctx, release, func(name string) bool {
			return strings.HasPrefix(name, "sing-box_") && strings.Contains(name, "_linux_") && strings.HasSuffix(name, ".deb")
		}, readDeb)
		if err != nil {
			return err
		}
		for i, control := range controls {
			if !isPublished(release, control.Field("Package")) {
				continue
			}
			architecture := control.Field("Architecture")
			if packages[architecture] == nil {
				packages[architecture] = new(bytes.Buffer)
			}
			writeDeb(packages[architecture], assets[i], string(control), release.PoolPath(assets[i]))
		}
	}
	// Existing installations are configured with "*" as both suite and component.
	const root = "deb/dists/*"
	architectures := slices.Sorted(maps.Keys(packages))
	var checksums strings.Builder
	for _, architecture := range architectures {
		err := writePackages(&checksums, root, "*/binary-"+architecture+"/Packages", packages[architecture].Bytes())
		if err != nil {
			return err
		}
	}
	// apt refuses to update a known repository whose Origin, Label, Suite or Codename changed (apt-pkg/acquire-item.cc).
	index := fmt.Appendf(nil,
		"Origin: sagernet_apt_fury_io\nLabel: sagernet_apt_fury_io\nCodename: *\nArchitectures: %s\nComponents: *\nDate: %s\nSHA256:\n%s",
		strings.Join(architectures, " "), formatDate(now), checksums.String(),
	)
	err := writeFile(path.Join(root, "Release"), index)
	if err != nil {
		return err
	}
	signature, err := signer.Detach(index)
	if err != nil {
		return err
	}
	err = writeFile(path.Join(root, "Release.gpg"), signature)
	if err != nil {
		return err
	}
	signedIndex, err := signer.Clear(index)
	if err != nil {
		return err
	}
	return writeFile(path.Join(root, "InRelease"), signedIndex)
}

func buildIOS(ctx context.Context, release *Release, suite string, root string, now time.Time) error {
	assets, controls, err := readAssets(ctx, release, func(name string) bool {
		return strings.Contains(name, "-iphoneos-") && strings.HasSuffix(name, ".deb")
	}, readDeb)
	if err != nil {
		return err
	}
	var packages bytes.Buffer
	var architectures []string
	for i, control := range controls {
		architectures = append(architectures, control.Field("Architecture"))
		writeDeb(&packages, assets[i], string(control)+"\nIcon: "+baseURL+"ios/CydiaIcon.png", assets[i].DownloadURL)
	}
	var checksums strings.Builder
	err = writePackages(&checksums, root, "Packages", packages.Bytes())
	if err != nil {
		return err
	}
	// Sileo rejects repositories whose Release omits Architectures or Components (Sileo RepoManager.swift).
	return writeFile(path.Join(root, "Release"), fmt.Appendf(nil,
		"Origin: SagerNet\nLabel: SagerNet\nSuite: %s\nVersion: 1.0\nCodename: ios\nArchitectures: %s\nComponents: main\nDescription: sing-box for jailbroken iOS\nDate: %s\nSHA256:\n%s",
		suite, strings.Join(architectures, " "), formatDate(now), checksums.String(),
	))
}

func writeDeb(output *bytes.Buffer, asset *Asset, control string, filename string) {
	fmt.Fprintf(output, "%s\nFilename: %s\nSize: %d\nSHA256: %s\n\n", control, filename, asset.Size, asset.SHA256())
}

func writePackages(checksums *strings.Builder, root string, name string, content []byte) error {
	fmt.Fprintf(checksums, " %x %d %s\n", sha256.Sum256(content), len(content), name)
	return writeFile(path.Join(root, name), content)
}

func formatDate(date time.Time) string {
	return date.Format("Mon, 02 Jan 2006 15:04:05 +0000")
}
