package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

const (
	rpmNamespace       = "http://linux.duke.edu/metadata/rpm"
	commonNamespace    = "http://linux.duke.edu/metadata/common"
	fileListsNamespace = "http://linux.duke.edu/metadata/filelists"
	otherNamespace     = "http://linux.duke.edu/metadata/other"
	repoNamespace      = "http://linux.duke.edu/metadata/repo"

	rpmSensePrerequisite = 1<<6 | 1<<9 | 1<<10

	rpmFileGhost      = 1 << 6
	fileModeType      = 0o170000
	fileModeDirectory = 0o040000
)

var rpmComparisons = map[uint32]string{2: "LT", 4: "GT", 8: "EQ", 10: "LE", 12: "GE"}

type primaryMetadata struct {
	XMLName      xml.Name         `xml:"metadata"`
	Namespace    string           `xml:"xmlns,attr"`
	RPMNamespace string           `xml:"xmlns:rpm,attr"`
	Count        int              `xml:"packages,attr"`
	Packages     []primaryPackage `xml:"package"`
}

type primaryPackage struct {
	Type        string        `xml:"type,attr"`
	Name        string        `xml:"name"`
	Arch        string        `xml:"arch"`
	Version     rpmVersion    `xml:"version"`
	Checksum    checksum      `xml:"checksum"`
	Summary     string        `xml:"summary"`
	Description string        `xml:"description"`
	Packager    string        `xml:"packager"`
	URL         string        `xml:"url"`
	Time        packageTime   `xml:"time"`
	Size        packageSize   `xml:"size"`
	Location    location      `xml:"location"`
	Format      packageFormat `xml:"format"`
}

type rpmVersion struct {
	Epoch   string `xml:"epoch,attr,omitempty"`
	Version string `xml:"ver,attr,omitempty"`
	Release string `xml:"rel,attr,omitempty"`
}

type checksum struct {
	Type      string `xml:"type,attr"`
	PackageID string `xml:"pkgid,attr,omitempty"`
	Value     string `xml:",chardata"`
}

type packageTime struct {
	File  int64  `xml:"file,attr"`
	Build uint32 `xml:"build,attr"`
}

type packageSize struct {
	Package   int64  `xml:"package,attr"`
	Installed uint32 `xml:"installed,attr"`
	Archive   uint32 `xml:"archive,attr"`
}

type location struct {
	Path string `xml:"href,attr"`
}

type packageFormat struct {
	License     string        `xml:"rpm:license"`
	Vendor      string        `xml:"rpm:vendor"`
	Group       string        `xml:"rpm:group"`
	BuildHost   string        `xml:"rpm:buildhost"`
	SourceRPM   string        `xml:"rpm:sourcerpm"`
	HeaderRange headerRange   `xml:"rpm:header-range"`
	Provides    *relations    `xml:"rpm:provides"`
	Requires    *relations    `xml:"rpm:requires"`
	Conflicts   *relations    `xml:"rpm:conflicts"`
	Obsoletes   *relations    `xml:"rpm:obsoletes"`
	Files       []packageFile `xml:"file"`
}

type headerRange struct {
	Start int64 `xml:"start,attr"`
	End   int64 `xml:"end,attr"`
}

type relations struct {
	Entries []relation `xml:"rpm:entry"`
}

type relation struct {
	Name  string `xml:"name,attr"`
	Flags string `xml:"flags,attr,omitempty"`
	rpmVersion
	Prerequisite string `xml:"pre,attr,omitempty"`
}

type packageFile struct {
	Type string `xml:"type,attr,omitempty"`
	Path string `xml:",chardata"`
}

type fileListsMetadata struct {
	XMLName   xml.Name           `xml:"filelists"`
	Namespace string             `xml:"xmlns,attr"`
	Count     int                `xml:"packages,attr"`
	Packages  []fileListsPackage `xml:"package"`
}

type fileListsPackage struct {
	packageIdentity
	Files []packageFile `xml:"file"`
}

type otherMetadata struct {
	XMLName   xml.Name       `xml:"otherdata"`
	Namespace string         `xml:"xmlns,attr"`
	Count     int            `xml:"packages,attr"`
	Packages  []otherPackage `xml:"package"`
}

type otherPackage struct {
	packageIdentity
	Changelogs []changelog `xml:"changelog"`
}

type packageIdentity struct {
	ID      string     `xml:"pkgid,attr"`
	Name    string     `xml:"name,attr"`
	Arch    string     `xml:"arch,attr"`
	Version rpmVersion `xml:"version"`
}

type changelog struct {
	Author string `xml:"author,attr"`
	Date   uint32 `xml:"date,attr"`
	Text   string `xml:",chardata"`
}

type repoMetadata struct {
	XMLName   xml.Name   `xml:"repomd"`
	Namespace string     `xml:"xmlns,attr"`
	Revision  int64      `xml:"revision"`
	Data      []repoData `xml:"data"`
}

type repoData struct {
	Type         string   `xml:"type,attr"`
	Checksum     checksum `xml:"checksum"`
	OpenChecksum checksum `xml:"open-checksum"`
	Location     location `xml:"location"`
	Timestamp    int64    `xml:"timestamp"`
	Size         int      `xml:"size"`
	OpenSize     int      `xml:"open-size"`
}

func buildRPM(ctx context.Context, releases []*Release, signer *signer, now time.Time) error {
	primary := primaryMetadata{Namespace: commonNamespace, RPMNamespace: rpmNamespace}
	fileLists := fileListsMetadata{Namespace: fileListsNamespace}
	other := otherMetadata{Namespace: otherNamespace}
	for _, release := range releases {
		assets, packages, err := readAssets(ctx, release, func(name string) bool {
			return strings.HasPrefix(name, "sing-box_") && strings.Contains(name, "_linux_") && strings.HasSuffix(name, ".rpm")
		}, readRPM)
		if err != nil {
			return err
		}
		for i, rpm := range packages {
			if !isPublished(release, rpm.header.String(rpmTagName)) {
				continue
			}
			files := rpm.Files()
			identity := rpm.Identity(assets[i])
			primary.Packages = append(primary.Packages, rpm.Primary(assets[i], release.PoolPath(assets[i]), files))
			fileLists.Packages = append(fileLists.Packages, fileListsPackage{identity, files})
			other.Packages = append(other.Packages, otherPackage{identity, rpm.Changelogs()})
		}
	}
	primary.Count = len(primary.Packages)
	fileLists.Count = len(fileLists.Packages)
	other.Count = len(other.Packages)
	index := repoMetadata{Namespace: repoNamespace, Revision: now.Unix()}
	for _, metadata := range []struct {
		name    string
		content any
	}{
		{"primary", primary},
		{"filelists", fileLists},
		{"other", other},
	} {
		data, err := writeRepoData(metadata.name, metadata.content, now)
		if err != nil {
			return err
		}
		index.Data = append(index.Data, data)
	}
	content, err := marshalXML(index)
	if err != nil {
		return err
	}
	err = writeFile("rpm/repodata/repomd.xml", content)
	if err != nil {
		return err
	}
	signature, err := signer.Detach(content)
	if err != nil {
		return err
	}
	return writeFile("rpm/repodata/repomd.xml.asc", signature)
}

func writeRepoData(name string, value any, now time.Time) (repoData, error) {
	content, err := marshalXML(value)
	if err != nil {
		return repoData{}, err
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err = writer.Write(content)
	if err != nil {
		return repoData{}, err
	}
	err = writer.Close()
	if err != nil {
		return repoData{}, err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(compressed.Bytes()))
	location := location{"repodata/" + hash + "-" + name + ".xml.gz"}
	return repoData{
		Type:         name,
		Checksum:     checksum{Type: "sha256", Value: hash},
		OpenChecksum: checksum{Type: "sha256", Value: fmt.Sprintf("%x", sha256.Sum256(content))},
		Location:     location,
		Timestamp:    now.Unix(),
		Size:         compressed.Len(),
		OpenSize:     len(content),
	}, writeFile("rpm/"+location.Path, compressed.Bytes())
}

func marshalXML(value any) ([]byte, error) {
	content, err := xml.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), content...), nil
}

func (p *rpmPackage) Version() rpmVersion {
	return rpmVersion{
		Epoch:   fmt.Sprint(p.header.Integer(rpmTagEpoch)),
		Version: p.header.String(rpmTagVersion),
		Release: p.header.String(rpmTagRelease),
	}
}

func (p *rpmPackage) Identity(asset *Asset) packageIdentity {
	return packageIdentity{
		ID:      asset.SHA256(),
		Name:    p.header.String(rpmTagName),
		Arch:    p.header.String(rpmTagArch),
		Version: p.Version(),
	}
}

func (p *rpmPackage) Primary(asset *Asset, poolPath string, files []packageFile) primaryPackage {
	format := packageFormat{
		License:     p.header.String(rpmTagLicense),
		Vendor:      p.header.String(rpmTagVendor),
		Group:       p.header.String(rpmTagGroup),
		BuildHost:   p.header.String(rpmTagBuildHost),
		SourceRPM:   p.header.String(rpmTagSourceRPM),
		HeaderRange: headerRange{p.headerStart, p.headerEnd},
		Provides:    p.Relations(rpmTagProvideName, rpmTagProvideFlags, rpmTagProvideVersion),
		Requires:    p.Relations(rpmTagRequireName, rpmTagRequireFlags, rpmTagRequireVersion),
		Conflicts:   p.Relations(rpmTagConflictName, rpmTagConflictFlags, rpmTagConflictVersion),
		Obsoletes:   p.Relations(rpmTagObsoleteName, rpmTagObsoleteFlags, rpmTagObsoleteVersion),
	}
	for _, file := range files {
		if strings.HasPrefix(file.Path, "/etc/") || strings.Contains(file.Path, "bin/") || file.Path == "/usr/lib/sendmail" {
			format.Files = append(format.Files, file)
		}
	}
	return primaryPackage{
		Type:        "rpm",
		Name:        p.header.String(rpmTagName),
		Arch:        p.header.String(rpmTagArch),
		Version:     p.Version(),
		Checksum:    checksum{Type: "sha256", PackageID: "YES", Value: asset.SHA256()},
		Summary:     p.header.String(rpmTagSummary),
		Description: p.header.String(rpmTagDescription),
		Packager:    p.header.String(rpmTagPackager),
		URL:         p.header.String(rpmTagURL),
		Time:        packageTime{asset.UpdatedAt.Unix(), p.header.Integer(rpmTagBuildTime)},
		Size:        packageSize{asset.Size, p.header.Integer(rpmTagSize), p.signature.Integer(rpmSignatureTagPayloadSize)},
		Location:    location{poolPath},
		Format:      format,
	}
}

func (p *rpmPackage) Relations(nameTag uint32, flagsTag uint32, versionTag uint32) *relations {
	flags := p.header.Integers(flagsTag)
	versions := p.header.Strings(versionTag)
	var entries []relation
	for i, name := range p.header.Strings(nameTag) {
		if strings.HasPrefix(name, "rpmlib(") {
			continue
		}
		entry := relation{Name: name, Flags: rpmComparisons[flags[i]&0xf]}
		if versions[i] != "" {
			entry.rpmVersion = parseRPMVersion(versions[i])
		}
		if nameTag == rpmTagRequireName && flags[i]&rpmSensePrerequisite != 0 {
			entry.Prerequisite = "1"
		}
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		return nil
	}
	return &relations{entries}
}

func parseRPMVersion(content string) rpmVersion {
	epoch, version, loaded := strings.Cut(content, ":")
	if !loaded {
		epoch, version = "0", content
	}
	version, release, _ := strings.Cut(version, "-")
	return rpmVersion{epoch, version, release}
}

func (p *rpmPackage) Files() []packageFile {
	directories := p.header.Strings(rpmTagDirNames)
	directoryIndexes := p.header.Integers(rpmTagDirIndexes)
	modes := p.header.Integers(rpmTagFileModes)
	flags := p.header.Integers(rpmTagFileFlags)
	var files []packageFile
	for i, name := range p.header.Strings(rpmTagBaseNames) {
		file := packageFile{Path: directories[directoryIndexes[i]] + name}
		if modes[i]&fileModeType == fileModeDirectory {
			file.Type = "dir"
		} else if flags[i]&rpmFileGhost != 0 {
			file.Type = "ghost"
		}
		files = append(files, file)
	}
	return files
}

func (p *rpmPackage) Changelogs() []changelog {
	authors := p.header.Strings(rpmTagChangelogName)
	texts := p.header.Strings(rpmTagChangelogText)
	var changelogs []changelog
	for i, date := range p.header.Integers(rpmTagChangelogTime) {
		changelogs = append(changelogs, changelog{authors[i], date, texts[i]})
	}
	return changelogs
}
