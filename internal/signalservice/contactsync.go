package signalservice

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/store"

	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

type syncedContact struct {
	*proto.ContactDetails
	image []byte
}

// parseContactStream parses a varint-length-prefixed stream of ContactDetails protobufs.
// Keep inline avatars with their owning contact.
func parseContactStream(data []byte) ([]syncedContact, error) {
	var contacts []syncedContact
	offset := 0

	for offset < len(data) {
		// Read varint length prefix.
		msgLen, n := binary.Uvarint(data[offset:])
		if n <= 0 {
			return nil, fmt.Errorf("contactsync: varint decode failed at offset %d (n=%d)", offset, n)
		}
		offset += n

		if msgLen > uint64(len(data)-offset) {
			return nil, fmt.Errorf("contactsync: message overflows data at offset %d", offset)
		}

		var cd proto.ContactDetails
		if err := pb.Unmarshal(data[offset:offset+int(msgLen)], &cd); err != nil {
			return nil, fmt.Errorf("contactsync: unmarshal at offset %d: %w", offset, err)
		}
		offset += int(msgLen)

		item := syncedContact{ContactDetails: &cd}
		if av := cd.GetAvatar(); av != nil && av.GetLength() > 0 {
			avatarLen := int(av.GetLength())
			if offset+avatarLen > len(data) {
				// Truncated avatar at end of stream — tolerate.
				break
			}
			item.image = data[offset : offset+avatarLen]
			offset += avatarLen
		}

		contacts = append(contacts, item)
	}

	return contacts, nil
}

// requestContactSync sends a SyncMessage.Request{Type:CONTACTS} to our own
// primary device (device 1) to trigger a contact sync response.
func (s *Service) RequestContactSync(ctx context.Context) error {
	return s.sendSync(ctx, &proto.SyncMessage{Request: &proto.SyncMessage_Request{Type: proto.SyncMessage_Request_CONTACTS.Enum()}})
}

// RequestSync requests the data still supported by the Android protocol.
// Groups V2 are discovered from storage, the old GROUPS type is reserved.
func (s *Service) RequestSync(ctx context.Context) error {
	for _, kind := range []proto.SyncMessage_Request_Type{proto.SyncMessage_Request_CONTACTS, proto.SyncMessage_Request_BLOCKED, proto.SyncMessage_Request_CONFIGURATION, proto.SyncMessage_Request_KEYS} {
		if err := s.sendSync(ctx, &proto.SyncMessage{Request: &proto.SyncMessage_Request{Type: &kind}}); err != nil {
			return fmt.Errorf("sync %s: %w", kind, err)
		}
	}
	return nil
}

func (s *Service) sendSync(ctx context.Context, sync *proto.SyncMessage) error {
	padSync(sync)
	data, err := pb.Marshal(&proto.Content{SyncMessage: sync})
	if err != nil {
		return err
	}
	return s.sendEncryptedMessage(ctx, s.localACI, data)
}

func padSync(sync *proto.SyncMessage) {
	var size [2]byte
	rand.Read(size[:])
	sync.Padding = make([]byte, 1+binary.BigEndian.Uint16(size[:])%512)
	rand.Read(sync.Padding)
}

func contactStream(rows []store.Contact) ([]byte, error) {
	var stream []byte
	for _, row := range rows {
		if row.Hidden {
			continue
		}
		id, err := uuid.Parse(row.ACI)
		if err != nil {
			continue
		}
		cd := &proto.ContactDetails{AciBinary: id[:]}
		if row.ExpireVersion > 0 {
			cd.ExpireTimer = &row.Expiration
			cd.ExpireTimerVersion = &row.ExpireVersion
		}
		if len(row.Avatar) > 0 {
			cd.Avatar = &proto.ContactDetails_Avatar{ContentType: pb.String(http.DetectContentType(row.Avatar)), Length: pb.Uint32(uint32(len(row.Avatar)))}
		}
		if row.Number != "" {
			cd.Number = &row.Number
		}
		if row.Name != "" {
			cd.Name = &row.Name
		}
		data, err := pb.Marshal(cd)
		if err != nil {
			return nil, err
		}
		stream = binary.AppendUvarint(stream, uint64(len(data)))
		stream = append(stream, data...)
		stream = append(stream, row.Avatar...)
		if len(stream) > MaxAttachmentSize {
			return nil, fmt.Errorf("contact stream too large")
		}
	}
	return stream, nil
}

func (s *Service) SendContacts(ctx context.Context) error {
	contacts, err := s.store.SyncContacts()
	if err != nil {
		return err
	}
	stream, err := contactStream(contacts)
	if err != nil || len(stream) == 0 {
		return err
	}
	ptr, err := s.UploadAttachment(ctx, stream, "", "application/octet-stream")
	if err != nil {
		return err
	}
	return s.sendSync(ctx, &proto.SyncMessage{Contacts: &proto.SyncMessage_Contacts{Blob: ptr, Complete: pb.Bool(true)}})
}
