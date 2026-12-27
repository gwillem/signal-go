package main

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/google/uuid"
	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

// Signal indexes body ranges in UTF-16 code units, as in Java String.
func bodyRanges(text string, p options, prefix string, resolve func(string) (string, error)) ([]*proto.BodyRange, error) {
	if !p.has(prefix+"mention") && !p.has(prefix+"text-style") {
		return nil, nil
	}
	units := utf16.Encode([]rune(text))
	boundary := func(offset uint64) bool {
		return offset == uint64(len(units)) || (offset < uint64(len(units)) && (units[offset] < 0xdc00 || units[offset] > 0xdfff))
	}
	var ranges []*proto.BodyRange
	for _, kind := range []string{"mention", "text-style"} {
		for _, spec := range p[prefix+kind] {
			parts := strings.SplitN(spec, ":", 3)
			if len(parts) != 3 {
				return nil, fmt.Errorf("expected start:length:value for --%s%s", prefix, kind)
			}
			start, e1 := strconv.ParseUint(parts[0], 10, 32)
			length, e2 := strconv.ParseUint(parts[1], 10, 32)
			if e1 != nil || e2 != nil || length == 0 || !boundary(start) || !boundary(start+length) {
				return nil, fmt.Errorf("invalid UTF-16 range for --%s%s", prefix, kind)
			}
			r := &proto.BodyRange{Start: pb.Uint32(uint32(start)), Length: pb.Uint32(uint32(length))}
			if kind == "mention" {
				id, err := resolve(parts[2])
				if err != nil {
					return nil, err
				}
				aci, err := uuid.Parse(id)
				if err != nil {
					return nil, fmt.Errorf("mention requires an ACI")
				}
				r.AssociatedValue = &proto.BodyRange_MentionAciBinary{MentionAciBinary: aci[:]}
			} else {
				style, ok := proto.BodyRange_Style_value[parts[2]]
				if !ok {
					return nil, fmt.Errorf("unknown text style %q", parts[2])
				}
				r.AssociatedValue = &proto.BodyRange_Style_{Style: proto.BodyRange_Style(style)}
			}
			ranges = append(ranges, r)
		}
	}
	return ranges, nil
}

func addRanges(c *client.Client, data object, ranges []*proto.BodyRange) {
	var mentions, styles []object
	for _, r := range ranges {
		item := object{"start": r.GetStart(), "length": r.GetLength()}
		switch r.GetAssociatedValue().(type) {
		case *proto.BodyRange_Style_:
			item["style"] = r.GetStyle().String()
			styles = append(styles, item)
		case *proto.BodyRange_MentionAci, *proto.BodyRange_MentionAciBinary:
			id := uuidString(r.GetMentionAciBinary(), r.GetMentionAci())
			number := c.LookupNumber(id)
			item["name"], item["uuid"], item["number"] = identifier(number, id), id, nullable(number)
			mentions = append(mentions, item)
		}
	}
	if len(mentions) > 0 {
		data["mentions"] = mentions
	}
	if len(styles) > 0 {
		data["textStyles"] = styles
	}
}
