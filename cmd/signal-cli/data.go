package main

import (
	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
)

func addAddress(c *client.Client, o object, field, id string) {
	number := c.LookupNumber(id)
	o[field] = nullable(identifier(number, id))
	o[field+"Uuid"] = nullable(id)
	o[field+"Number"] = nullable(number)
}

func addDataFields(c *client.Client, data object, dm *proto.DataMessage) {
	data["isExpirationUpdate"] = dm.GetFlags()&uint32(proto.DataMessage_EXPIRATION_TIMER_UPDATE) != 0
	data["isEndSession"] = dm.GetFlags()&uint32(proto.DataMessage_END_SESSION) != 0
	data["isProfileKeyUpdate"] = dm.GetFlags()&uint32(proto.DataMessage_PROFILE_KEY_UPDATE) != 0
	data["hasProfileKey"] = len(dm.GetProfileKey()) != 0
	if call := dm.GetGroupCallUpdate(); call != nil {
		data["groupCallUpdate"] = object{"eraId": call.GetEraId()}
	}
	if payment := dm.GetPayment().GetNotification(); payment != nil {
		data["payment"] = object{"note": payment.GetNote(), "receipt": payment.GetMobileCoin().GetReceipt()}
	}
	if pin := dm.GetPinMessage(); pin != nil {
		item := object{"targetSentTimestamp": pin.GetTargetSentTimestamp(), "pinDurationSeconds": pin.GetPinDurationSeconds()}
		addAddress(c, item, "targetAuthor", uuidString(pin.TargetAuthorAciBinary, ""))
		data["pinMessage"] = item
	}
	if unpin := dm.GetUnpinMessage(); unpin != nil {
		item := object{"targetSentTimestamp": unpin.GetTargetSentTimestamp()}
		addAddress(c, item, "targetAuthor", uuidString(unpin.TargetAuthorAciBinary, ""))
		data["unpinMessage"] = item
	}
	if del := dm.GetAdminDelete(); del != nil {
		item := object{"targetSentTimestamp": del.GetTargetSentTimestamp(), "targetTimestamp": del.GetTargetSentTimestamp()}
		addAddress(c, item, "targetAuthor", uuidString(del.TargetAuthorAciBinary, ""))
		data["adminDelete"] = item
	}
	var previews, contacts []object
	for _, p := range dm.GetPreview() {
		item := object{"url": p.GetUrl(), "title": p.GetTitle(), "description": p.GetDescription()}
		if p.Image != nil {
			item["image"] = attachmentObject(p.Image)
		}
		previews = append(previews, item)
	}
	if len(previews) > 0 {
		data["previews"] = previews
	}
	for _, contact := range dm.GetContact() {
		contacts = append(contacts, sharedContact(contact))
	}
	if len(contacts) > 0 {
		data["contacts"] = contacts
	}
}

// Copy only public contact fields. AttachmentPointer also contains the
// download key, so never serialize the underlying protobuf to JSON.
func sharedContact(contact *proto.DataMessage_Contact) object {
	n := contact.GetName()
	item := object{"organization": contact.GetOrganization(), "name": object{"given": n.GetGivenName(), "family": n.GetFamilyName(), "middle": n.GetMiddleName(), "prefix": n.GetPrefix(), "suffix": n.GetSuffix(), "nickname": n.GetNickname()}}
	if av := contact.GetAvatar(); av.GetAvatar() != nil {
		item["avatar"] = object{"isProfile": av.GetIsProfile(), "attachment": attachmentObject(av.Avatar)}
	}
	var phones, emails, addresses []object
	for _, phone := range contact.GetNumber() {
		phones = append(phones, object{"value": phone.GetValue(), "type": phone.GetType().String(), "label": phone.GetLabel()})
	}
	for _, email := range contact.GetEmail() {
		emails = append(emails, object{"value": email.GetValue(), "type": email.GetType().String(), "label": email.GetLabel()})
	}
	for _, a := range contact.GetAddress() {
		addresses = append(addresses, object{"type": a.GetType().String(), "label": a.GetLabel(), "street": a.GetStreet(), "pobox": a.GetPobox(), "neighborhood": a.GetNeighborhood(), "city": a.GetCity(), "region": a.GetRegion(), "postcode": a.GetPostcode(), "country": a.GetCountry()})
	}
	if len(phones) > 0 {
		item["phone"] = phones
	}
	if len(emails) > 0 {
		item["email"] = emails
	}
	if len(addresses) > 0 {
		item["address"] = addresses
	}
	return item
}
