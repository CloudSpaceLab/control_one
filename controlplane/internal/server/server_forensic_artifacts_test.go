package server

import (
	"bytes"
	"testing"
	"time"
)

func TestForensicWindowsEventIdentityAndDigest(t *testing.T) {
	raw := []byte(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><TimeCreated SystemTime="2026-12-17T00:00:01.1234567Z"/><Channel>Security</Channel><Computer>Cloudspace</Computer><EventRecordID>42</EventRecordID></System></Event>`)
	stamp := time.Date(2026, 12, 17, 0, 0, 1, 123456000, time.UTC)
	provenance, err := matchForensicWindowsEvent(raw, "Security", "Microsoft-Windows-Security-Auditing", "cloudspace", stamp)
	if err != nil || !bytes.Contains(provenance, []byte(`"windows_record_id":"42"`)) {
		t.Fatalf("matching artifact rejected: %v", err)
	}
	if _, err = matchForensicWindowsEvent(raw, "System", "Microsoft-Windows-Security-Auditing", "cloudspace", stamp); err == nil {
		t.Fatal("wrong channel accepted")
	}
	if _, err = matchForensicWindowsEvent(raw, "Security", "Microsoft-Windows-Security-Auditing", "other-host", stamp); err == nil {
		t.Fatal("wrong host accepted")
	}
	if _, err = matchForensicWindowsEvent(raw, "Security", "Microsoft-Windows-Security-Auditing", "cloudspace", stamp.Add(time.Millisecond)); err == nil {
		t.Fatal("wrong timestamp accepted")
	}
	if _, err = matchForensicWindowsEvent(append(bytes.Clone(raw), raw...), "Security", "Microsoft-Windows-Security-Auditing", "cloudspace", stamp); err == nil {
		t.Fatal("multiple events accepted")
	}
	if forensicDigest(raw) == forensicDigest(append(bytes.Clone(raw), ' ')) {
		t.Fatal("changed bytes kept the same digest")
	}
}
