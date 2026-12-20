package logs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsEventCursorCommitAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cursor.json")
	events := []StructuredLog{{Labels: map[string]string{"control_one.windows.channel": "Security", "control_one.windows.record_id": "12"}}, {Labels: map[string]string{"control_one.windows.channel": "Security", "control_one.windows.record_id": "10"}}, {Labels: map[string]string{"control_one.windows.channel": "System", "control_one.windows.record_id": "7"}}}
	if err := CommitWindowsEventCursors(path, events); err != nil {
		t.Fatal(err)
	}
	if err := CommitWindowsEventCursors(path, []StructuredLog{{Labels: map[string]string{"control_one.windows.channel": "Security", "control_one.windows.record_id": "13"}}}); err != nil {
		t.Fatal(err)
	}
	state, err := ReadWindowsEventCursors(path)
	if err != nil || state["Security"] != 13 || state["System"] != 7 {
		t.Fatalf("state=%v error=%v", state, err)
	}
	if err = os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadWindowsEventCursors(path); err == nil {
		t.Fatal("corrupt checkpoint accepted")
	}
}
