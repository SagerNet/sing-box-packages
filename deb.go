package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"io"
	"path"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/ulikunitz/xz"
)

const arMagic = "!<arch>\n"

type debControl string

func (c debControl) Field(name string) string {
	for line := range strings.Lines(string(c)) {
		key, value, _ := strings.Cut(line, ":")
		if key == name {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func readDeb(reader io.Reader) (debControl, error) {
	magic := make([]byte, len(arMagic))
	_, err := io.ReadFull(reader, magic)
	if err != nil {
		return "", err
	}
	if string(magic) != arMagic {
		return "", E.New("not a Debian package")
	}
	for {
		var header [60]byte
		_, err = io.ReadFull(reader, header[:])
		if err != nil {
			return "", E.Cause(err, "read archive header")
		}
		name := strings.TrimRight(string(header[:16]), " /")
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		if err != nil {
			return "", E.Cause(err, "parse archive header")
		}
		if strings.HasPrefix(name, "control.tar") {
			return readControl(io.LimitReader(reader, size), path.Ext(name))
		}
		_, err = io.CopyN(io.Discard, reader, size+size%2)
		if err != nil {
			return "", err
		}
	}
}

func readControl(reader io.Reader, compression string) (debControl, error) {
	var err error
	switch compression {
	case ".gz":
		reader, err = gzip.NewReader(reader)
	case ".xz":
		reader, err = xz.NewReader(bufio.NewReader(reader))
	default:
		err = E.New("unsupported control archive: ", compression)
	}
	if err != nil {
		return "", err
	}
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if err != nil {
			return "", E.Cause(err, "find control file")
		}
		if path.Clean(header.Name) != "control" {
			continue
		}
		content, err := io.ReadAll(archive)
		if err != nil {
			return "", err
		}
		return debControl(strings.TrimSpace(string(content))), nil
	}
}
