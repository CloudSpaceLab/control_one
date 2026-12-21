package logs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ReadWindowsEventCursors reads only checkpoints committed after a batch was
// delivered or persisted. A damaged checkpoint fails closed instead of silently
// restarting from the newest records.
func ReadWindowsEventCursors(path string) (map[string]int64, error) {
	state := map[string]int64{}
	if strings.TrimSpace(path) == "" {
		return state, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &state); err != nil || state == nil {
		return nil, fmt.Errorf("invalid Windows event checkpoint")
	}
	return state, nil
}

func CommitWindowsEventCursors(path string, entries []StructuredLog) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	state, err := ReadWindowsEventCursors(path)
	if err != nil {
		return err
	}
	changed := false
	for _, e := range entries {
		channel := strings.TrimSpace(e.Labels["control_one.windows.channel"])
		id, err := strconv.ParseInt(e.Labels["control_one.windows.record_id"], 10, 64)
		if err == nil && channel != "" && id > state[channel] {
			state[channel] = id
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".windows-events-*.tmp")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err = json.NewEncoder(f).Encode(state); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}
