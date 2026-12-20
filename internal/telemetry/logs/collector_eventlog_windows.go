//go:build windows

package logs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CloudSpaceLab/control_one/internal/config"
	"go.uber.org/zap"
)

type eventLogCollector struct {
	cfg    config.LogSourceConfig
	logger *zap.Logger
}

func NewEventLogCollector(cfg config.LogSourceConfig, logger *zap.Logger) (Collector, error) {
	if len(cfg.EventChannels) == 0 && strings.TrimSpace(cfg.Program) == "" {
		return nil, errors.New("eventlog collector requires event_channels or program")
	}
	return &eventLogCollector{cfg: cfg, logger: logger}, nil
}

func (c *eventLogCollector) Run(ctx context.Context, out chan<- RawLog) error {
	channels := c.cfg.EventChannels
	if len(channels) == 0 {
		channels = []string{c.cfg.Program}
	}

	args := []string{"-NoProfile", "-Command"}
	cursors, err := ReadWindowsEventCursors(c.cfg.CursorStateFile)
	if err != nil {
		return fmt.Errorf("read Windows event checkpoint: %w", err)
	}
	script := buildPowerShellScriptWithCursors(channels, cursors)
	args = append(args, script)

	cmd := exec.CommandContext(ctx, "powershell.exe", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		return err
	}

	errCh := make(chan error, 2)

	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			c.logger.Debug("eventlog stderr", zap.String("line", scanner.Text()))
		}
		errCh <- scanner.Err()
	}()

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			evt := parseEventLogJSON(line)
			raw := RawLog{
				Timestamp: evt.Timestamp,
				Program:   evt.Provider,
				Source:    evt.Channel,
				Message:   evt.Message,
				Severity:  evt.Level,
				Hostname:  evt.Computer,
				Labels:    map[string]string{},
				Fields: map[string]any{
					"event_id":  evt.EventID,
					"record_id": evt.RecordID,
					"keywords":  evt.Keywords,
					"task":      evt.Task,
				},
			}
			for k, v := range c.cfg.Labels {
				raw.Labels[k] = v
			}
			if evt.EventID > 0 && evt.RecordID > 0 && evt.hasSourceTime {
				raw.Labels["control_one.windows.event_id"] = strconv.Itoa(evt.EventID)
				raw.Labels["control_one.windows.record_id"] = strconv.FormatInt(evt.RecordID, 10)
				raw.Labels["control_one.windows.provider"] = evt.Provider
				raw.Labels["control_one.windows.channel"] = evt.Channel
				raw.Labels["control_one.windows.computer"] = evt.Computer
				raw.Labels["control_one.windows.timestamp"] = evt.Timestamp.UTC().Format(time.RFC3339Nano)
			}
			select {
			case <-ctx.Done():
				errCh <- ctx.Err()
				return
			case out <- raw:
			}
		}
		if err := scanner.Err(); err != nil {
			errCh <- err
		} else {
			errCh <- cmd.Wait()
		}
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	}
	return nil
}

func buildPowerShellScript(channels []string) string {
	return buildPowerShellScriptWithCursors(channels, nil)
}

func buildPowerShellScriptWithCursors(channels []string, cursors map[string]int64) string {
	quoted := make([]string, 0, len(channels))
	for _, ch := range channels {
		ch = strings.TrimSpace(ch)
		if ch != "" {
			quoted = append(quoted, "'"+strings.ReplaceAll(ch, "'", "''")+"'")
		}
	}
	if len(quoted) == 0 {
		quoted = append(quoted, "'Application'")
	}
	// Poll so emitted JSON is written directly to the child stdout. PowerShell
	// event-job callbacks do not forward Write-Output to this pipe.
	// Probe each channel before entering the polling loop.  Previously all
	// Get-WinEvent errors were swallowed, so a service without Security-log
	// access looked healthy while silently collecting zero events.
	var saved []string
	for channel, id := range cursors {
		if id > 0 {
			saved = append(saved, "'"+strings.ReplaceAll(channel, "'", "''")+"'="+strconv.FormatInt(id, 10))
		}
	}
	sort.Strings(saved)
	return "$channels = @(" + strings.Join(quoted, ",") + "); $saved = @{" + strings.Join(saved, ";") + "}; $cursor = @{}; foreach ($channel in $channels) { try { $initial = @(Get-WinEvent -LogName $channel -MaxEvents 25 -ErrorAction Stop | Sort-Object RecordId); if ($saved.ContainsKey($channel)) { if ($initial.Count -gt 0 -and [int64]$initial[-1].RecordId -lt [int64]$saved[$channel]) { throw 'event log record IDs reset; checkpoint requires review' }; $cursor[$channel] = [int64]$saved[$channel] } else { $cursor[$channel] = if ($initial.Count -gt 0) { [int64]$initial[0].RecordId - 1 } else { 0 } } } catch { [Console]::Error.WriteLine(('eventlog channel {0} unavailable: {1}' -f $channel, $_.Exception.Message)); exit 1 } }; while ($true) {" +
		"$backlog = $false; foreach ($channel in $channels) {" +
		"try { $xpath = '*[System[EventRecordID > ' + $cursor[$channel] + ']]'; $events = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -Oldest -MaxEvents 500 -ErrorAction Stop); if ($events.Count -eq 500) { $backlog = $true }; foreach ($evt in $events) { $data = @{ 'Timestamp' = $evt.TimeCreated.ToUniversalTime().ToString('o'); 'Provider' = $evt.ProviderName; 'Channel' = $evt.LogName; 'Message' = $evt.FormatDescription(); 'Level' = $evt.LevelDisplayName; 'EventID' = $evt.Id; 'RecordId' = [int64]$evt.RecordId; 'Computer' = $evt.MachineName; 'Keywords' = $evt.KeywordsDisplayNames; 'Task' = $evt.TaskDisplayName }; [Console]::Out.WriteLine(($data | ConvertTo-Json -Compress)); $cursor[$channel] = [int64]$evt.RecordId } } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { [Console]::Error.WriteLine(('eventlog channel {0} polling failed: {1}' -f $channel, $_.Exception.Message)) } } }" +
		"; if (-not $backlog) { Start-Sleep -Seconds 5 } }"
}

type eventRecord struct {
	hasSourceTime bool
	Timestamp     time.Time
	Provider      string
	Channel       string
	Message       string
	Level         string
	EventID       int
	RecordID      int64
	Computer      string
	Keywords      any
	Task          any
}

func parseEventLogJSON(line string) eventRecord {
	var evt eventRecord
	_ = json.Unmarshal([]byte(line), &evt)
	evt.hasSourceTime = !evt.Timestamp.IsZero()
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC()
	}
	if evt.Level == "" {
		evt.Level = "info"
	}
	return evt
}

func init() {
	RegisterCollectorFactory("eventlog", NewEventLogCollector)
}
