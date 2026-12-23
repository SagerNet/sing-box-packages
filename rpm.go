package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	rpmLeadSize  = 96
	rpmLeadMagic = "\xed\xab\xee\xdb"

	rpmHeaderSize  = 16
	rpmHeaderMagic = "\x8e\xad\xe8\x01"

	rpmTypeInt16 = 3
	rpmTypeInt32 = 4

	rpmSignatureTagPayloadSize = 1007

	rpmTagName            = 1000
	rpmTagVersion         = 1001
	rpmTagRelease         = 1002
	rpmTagEpoch           = 1003
	rpmTagSummary         = 1004
	rpmTagDescription     = 1005
	rpmTagBuildTime       = 1006
	rpmTagBuildHost       = 1007
	rpmTagSize            = 1009
	rpmTagVendor          = 1011
	rpmTagLicense         = 1014
	rpmTagPackager        = 1015
	rpmTagGroup           = 1016
	rpmTagURL             = 1020
	rpmTagArch            = 1022
	rpmTagFileModes       = 1030
	rpmTagFileFlags       = 1037
	rpmTagSourceRPM       = 1044
	rpmTagProvideName     = 1047
	rpmTagRequireFlags    = 1048
	rpmTagRequireName     = 1049
	rpmTagRequireVersion  = 1050
	rpmTagConflictFlags   = 1053
	rpmTagConflictName    = 1054
	rpmTagConflictVersion = 1055
	rpmTagChangelogTime   = 1080
	rpmTagChangelogName   = 1081
	rpmTagChangelogText   = 1082
	rpmTagObsoleteName    = 1090
	rpmTagProvideFlags    = 1112
	rpmTagProvideVersion  = 1113
	rpmTagObsoleteFlags   = 1114
	rpmTagObsoleteVersion = 1115
	rpmTagDirIndexes      = 1116
	rpmTagBaseNames       = 1117
	rpmTagDirNames        = 1118
)

type rpmPackage struct {
	signature   *rpmHeader
	header      *rpmHeader
	headerStart int64
	headerEnd   int64
}

type rpmHeader struct {
	entries map[uint32]rpmEntry
	store   []byte
}

type rpmEntry struct {
	Tag    uint32
	Type   uint32
	Offset uint32
	Count  uint32
}

func readRPM(reader io.Reader) (*rpmPackage, error) {
	lead := make([]byte, rpmLeadSize)
	_, err := io.ReadFull(reader, lead)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(lead, []byte(rpmLeadMagic)) {
		return nil, E.New("not an RPM package")
	}
	signature, signatureSize, err := readRPMHeader(reader)
	if err != nil {
		return nil, E.Cause(err, "read signature")
	}
	padding := -signatureSize & 7
	_, err = io.CopyN(io.Discard, reader, padding)
	if err != nil {
		return nil, err
	}
	header, headerSize, err := readRPMHeader(reader)
	if err != nil {
		return nil, E.Cause(err, "read header")
	}
	headerStart := rpmLeadSize + signatureSize + padding
	return &rpmPackage{signature, header, headerStart, headerStart + headerSize}, nil
}

func readRPMHeader(reader io.Reader) (*rpmHeader, int64, error) {
	var intro struct {
		Magic     [4]byte
		Reserved  uint32
		Count     uint32
		StoreSize uint32
	}
	err := binary.Read(reader, binary.BigEndian, &intro)
	if err != nil {
		return nil, 0, err
	}
	if string(intro.Magic[:]) != rpmHeaderMagic {
		return nil, 0, E.New("bad header magic")
	}
	entries := make([]rpmEntry, intro.Count)
	err = binary.Read(reader, binary.BigEndian, entries)
	if err != nil {
		return nil, 0, err
	}
	header := &rpmHeader{
		entries: make(map[uint32]rpmEntry, len(entries)),
		store:   make([]byte, intro.StoreSize),
	}
	for _, entry := range entries {
		header.entries[entry.Tag] = entry
	}
	_, err = io.ReadFull(reader, header.store)
	if err != nil {
		return nil, 0, err
	}
	return header, rpmHeaderSize + int64(binary.Size(entries)) + int64(len(header.store)), nil
}

func (h *rpmHeader) Strings(tag uint32) []string {
	entry, loaded := h.entries[tag]
	if !loaded {
		return nil
	}
	return strings.SplitN(string(h.store[entry.Offset:]), "\x00", int(entry.Count)+1)[:entry.Count]
}

func (h *rpmHeader) String(tag uint32) string {
	values := h.Strings(tag)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func (h *rpmHeader) Integers(tag uint32) []uint32 {
	entry := h.entries[tag]
	values := make([]uint32, entry.Count)
	for i := range values {
		switch entry.Type {
		case rpmTypeInt16:
			values[i] = uint32(binary.BigEndian.Uint16(h.store[int(entry.Offset)+i*2:]))
		case rpmTypeInt32:
			values[i] = binary.BigEndian.Uint32(h.store[int(entry.Offset)+i*4:])
		}
	}
	return values
}

func (h *rpmHeader) Integer(tag uint32) uint32 {
	values := h.Integers(tag)
	if len(values) == 0 {
		return 0
	}
	return values[0]
}
