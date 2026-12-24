package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/klauspost/compress/zstd"
)

const pacmanDatabase = "sagernet"

var pacmanFields = []struct {
	name string
	key  string
}{
	{"NAME", "pkgname"},
	{"VERSION", "pkgver"},
	{"DESC", "pkgdesc"},
	{"GROUPS", "group"},
	{"ISIZE", "size"},
	{"URL", "url"},
	{"LICENSE", "license"},
	{"ARCH", "arch"},
	{"BUILDDATE", "builddate"},
	{"PACKAGER", "packager"},
	{"REPLACES", "replaces"},
	{"CONFLICTS", "conflict"},
	{"PROVIDES", "provides"},
	{"DEPENDS", "depend"},
	{"OPTDEPENDS", "optdepend"},
}

type pacmanPackage struct {
	info  map[string][]string
	files []string
}

func (p *pacmanPackage) Field(key string) string {
	return strings.Join(p.info[key], " ")
}

func (p *pacmanPackage) Description(release *Release, asset *Asset) []byte {
	var output bytes.Buffer
	// libalpm rejects file names containing a slash (lib/libalpm/be_sync.c), so the release tag is separated by a colon.
	writePacmanField(&output, "FILENAME", release.Tag+":"+asset.Name)
	writePacmanField(&output, "CSIZE", strconv.FormatInt(asset.Size, 10))
	writePacmanField(&output, "SHA256SUM", asset.SHA256())
	for _, field := range pacmanFields {
		writePacmanField(&output, field.name, p.info[field.key]...)
	}
	return output.Bytes()
}

func writePacmanField(output *bytes.Buffer, name string, values ...string) {
	if len(values) == 0 {
		return
	}
	output.WriteString("%" + name + "%\n" + strings.Join(values, "\n") + "\n\n")
}

func buildPacman(ctx context.Context, releases []*Release, signer *signer, now time.Time) error {
	databases := make(map[string]*pacmanWriter)
	for _, release := range releases {
		assets, packages, err := readAssets(ctx, release, func(name string) bool {
			return isLinuxPackage(name, ".pkg.tar.zst")
		}, readPacman)
		if err != nil {
			return err
		}
		for i, pkg := range packages {
			if !isPublished(release, pkg.Field("pkgname")) {
				continue
			}
			architecture := pkg.Field("arch")
			if databases[architecture] == nil {
				databases[architecture] = newPacmanWriter(now)
			}
			err = databases[architecture].Add(pkg, pkg.Description(release, assets[i]))
			if err != nil {
				return err
			}
		}
	}
	for architecture, database := range databases {
		content, err := database.Close()
		if err != nil {
			return err
		}
		signature, err := signer.Detach(content)
		if err != nil {
			return err
		}
		for _, extension := range []string{".db", ".files"} {
			name := path.Join("pacman", architecture, pacmanDatabase+extension)
			err = writeFile(name, content)
			if err != nil {
				return err
			}
			err = writeFile(name+".sig", signature)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

type pacmanWriter struct {
	output     bytes.Buffer
	compressor *gzip.Writer
	archive    *tar.Writer
	now        time.Time
}

func newPacmanWriter(now time.Time) *pacmanWriter {
	writer := &pacmanWriter{now: now}
	writer.compressor = gzip.NewWriter(&writer.output)
	writer.archive = tar.NewWriter(writer.compressor)
	return writer
}

func (w *pacmanWriter) Add(pkg *pacmanPackage, description []byte) error {
	directory := pkg.Field("pkgname") + "-" + pkg.Field("pkgver") + "/"
	err := w.archive.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: directory, Mode: 0o755, ModTime: w.now})
	if err != nil {
		return err
	}
	for _, file := range []struct {
		name    string
		content []byte
	}{
		{"desc", description},
		{"files", []byte("%FILES%\n" + strings.Join(pkg.files, "\n") + "\n")},
	} {
		err = w.archive.WriteHeader(&tar.Header{Name: directory + file.name, Mode: 0o644, Size: int64(len(file.content)), ModTime: w.now})
		if err != nil {
			return err
		}
		_, err = w.archive.Write(file.content)
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *pacmanWriter) Close() ([]byte, error) {
	err := w.archive.Close()
	if err != nil {
		return nil, err
	}
	err = w.compressor.Close()
	return w.output.Bytes(), err
}

func readPacman(reader io.Reader) (*pacmanPackage, error) {
	decoder, err := zstd.NewReader(reader, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	var pkg pacmanPackage
	archive := tar.NewReader(decoder)
	for pkg.info == nil || pkg.files == nil {
		header, err := archive.Next()
		if err != nil {
			return nil, E.Cause(err, "find package metadata")
		}
		switch path.Clean(header.Name) {
		case ".PKGINFO":
			pkg.info, err = readPacmanInfo(archive)
		case ".MTREE":
			pkg.files, err = readPacmanFiles(archive)
		}
		if err != nil {
			return nil, E.Cause(err, "read ", header.Name)
		}
	}
	return &pkg, nil
}

func readPacmanInfo(reader io.Reader) (map[string][]string, error) {
	info := make(map[string][]string)
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		key, value, found := strings.Cut(scanner.Text(), " = ")
		if found && !strings.HasPrefix(key, "#") {
			info[key] = append(info[key], value)
		}
	}
	return info, scanner.Err()
}

func readPacmanFiles(reader io.Reader) ([]string, error) {
	decompressor, err := gzip.NewReader(reader)
	if err != nil {
		return nil, err
	}
	var files []string
	var defaultType string
	scanner := bufio.NewScanner(decompressor)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		fileType := defaultType
		for _, field := range fields[1:] {
			value, found := strings.CutPrefix(field, "type=")
			if found {
				fileType = value
			}
		}
		if fields[0] == "/set" {
			defaultType = fileType
			continue
		}
		// libarchive writes special characters in mtree paths as octal escapes (libarchive/archive_write_set_format_mtree.c).
		name, err := strconv.Unquote(`"` + strings.TrimPrefix(fields[0], "./") + `"`)
		if err != nil {
			return nil, E.Cause(err, "parse path: ", fields[0])
		}
		if strings.HasPrefix(name, ".") {
			continue
		}
		if fileType == "dir" {
			name += "/"
		}
		files = append(files, name)
	}
	slices.Sort(files)
	return files, scanner.Err()
}
