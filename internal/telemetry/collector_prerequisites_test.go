package telemetry

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/internal/config"
	"github.com/CloudSpaceLab/control_one/internal/telemetry/logs"
)

func TestMissingJournaldRemainsExplicitlyUnsupported(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := &Service{log: zap.NewNop()}
	out := make(chan logs.RawLog)
	s.runCollectorLoop(context.Background(), "test-node", config.LogSourceConfig{Program: "linux-auth", Type: "journald"}, out)
	states := s.LogSourceStates()
	if len(states) != 1 || states[0].State != "unsupported" || states[0].BackoffReason == "" {
		t.Fatalf("missing backend must remain visible as unsupported coverage: %#v", states)
	}
	if _, open := <-out; open {
		t.Fatal("unsupported collector left output open")
	}
}

type gatedReadyCollector struct {
	callback func()
	entered  chan struct{}
	allow    chan struct{}
	reported chan struct{}
}

func (c *gatedReadyCollector) SetReadyCallback(fn func()) { c.callback = fn }
func (c *gatedReadyCollector) Run(ctx context.Context, _ chan<- logs.RawLog) error {
	close(c.entered)
	select {
	case <-c.allow:
		c.callback()
		close(c.reported)
	case <-ctx.Done():
		return ctx.Err()
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestCollectorRetryDoesNotReportRunningBeforeReadiness(t *testing.T) {
	collector := &gatedReadyCollector{entered: make(chan struct{}), allow: make(chan struct{}), reported: make(chan struct{})}
	logs.RegisterCollectorFactory("ready-probe-test", func(config.LogSourceConfig, *zap.Logger) (logs.Collector, error) { return collector, nil })
	s := &Service{log: zap.NewNop()}
	source := config.LogSourceConfig{Program: "fixture", Type: "ready-probe-test"}
	s.updateLogSourceState(source, "stopped", "checkpoint requires review")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.runCollectorLoop(ctx, "test-node", source, make(chan logs.RawLog)); close(done) }()
	<-collector.entered
	if state := s.LogSourceStates()[0]; state.State != "stopped" || state.BackoffReason == "" {
		t.Fatalf("retry hid the problem before readiness: %+v", state)
	}
	close(collector.allow)
	<-collector.reported
	if state := s.LogSourceStates()[0]; state.State != "running" || state.BackoffReason != "" {
		t.Fatalf("validated collector did not report running: %+v", state)
	}
	cancel()
	<-done
}
