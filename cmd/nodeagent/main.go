package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/CloudSpaceLab/control_one/internal/access"
	"github.com/CloudSpaceLab/control_one/internal/agentruntime"
	"github.com/CloudSpaceLab/control_one/internal/api"
	"github.com/CloudSpaceLab/control_one/internal/compliance"
	"github.com/CloudSpaceLab/control_one/internal/config"
	"github.com/CloudSpaceLab/control_one/internal/dbquery"
	"github.com/CloudSpaceLab/control_one/internal/events"
	"github.com/CloudSpaceLab/control_one/internal/eventstream"
	"github.com/CloudSpaceLab/control_one/internal/fileaccess"
	"github.com/CloudSpaceLab/control_one/internal/hooks"
	"github.com/CloudSpaceLab/control_one/internal/logger"
	"github.com/CloudSpaceLab/control_one/internal/mesh"
	"github.com/CloudSpaceLab/control_one/internal/netflow"
	"github.com/CloudSpaceLab/control_one/internal/policy"
	"github.com/CloudSpaceLab/control_one/internal/procmon"
	"github.com/CloudSpaceLab/control_one/internal/provisioning"
	"github.com/CloudSpaceLab/control_one/internal/registration"
	"github.com/CloudSpaceLab/control_one/internal/scanner"
	"github.com/CloudSpaceLab/control_one/internal/scheduler"
	"github.com/CloudSpaceLab/control_one/internal/secrets"
	"github.com/CloudSpaceLab/control_one/internal/securityfacts"
	"github.com/CloudSpaceLab/control_one/internal/sessionrecording"
	"github.com/CloudSpaceLab/control_one/internal/telemetry"
	"github.com/CloudSpaceLab/control_one/internal/util"
	"github.com/CloudSpaceLab/control_one/internal/wizard"
)

func main() {
	if runAsWindowsService() {
		return
	}
	// Subcommand dispatch. We keep flag-style invocation for backwards compatibility
	// (`--join`, `--install-service`, etc.) but also accept simple subcommands like
	// `controlone-agent uninstall` and `controlone-agent verify-binary ...`.
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "verify-online-plan":
			if err := runVerifyOnlinePlan(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "offline-stage":
			if err := runOfflineStage(os.Args[2:], os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "offline-stage failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "uninstall":
			if err := runUninstall(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "verify-binary":
			if err := runVerifyBinary(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "verify-binary failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "rotate-cert":
			if err := runRotateCert(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "rotate-cert failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "rollback":
			if err := runRollback(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "rollback failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	cfgPath := flag.String("config", "", "path to node agent config file")
	joinURL := flag.String("join", "", "Control plane URL to enroll with")
	joinToken := flag.String("token", "", "Enrollment token")
	nodeName := flag.String("name", "", "Override node hostname")
	compliancePolicyID := flag.String("compliance-policy", "control-one-default-hardening", "Compliance policy to apply during enrollment")
	configDirFlag := flag.String("config-dir", defaultConfigDir(), "Config directory")
	dataDirFlag := flag.String("data-dir", defaultDataDir(), "Data directory")
	installServiceFlag := flag.Bool("install-service", false, "Install host service")
	startAfterJoin := flag.Bool("start", false, "Start agent after join")
	flag.Parse()

	if *joinURL != "" {
		if *joinToken == "" {
			fmt.Fprintln(os.Stderr, "error: --token is required with --join")
			os.Exit(1)
		}
		if err := runJoin(*joinURL, *joinToken, *nodeName, *configDirFlag, *dataDirFlag, *compliancePolicyID, *installServiceFlag, *startAfterJoin); err != nil {
			fmt.Fprintf(os.Stderr, "join failed: %v\n", err)
			os.Exit(1)
		}
		if !*startAfterJoin {
			return
		}
		*cfgPath = filepath.Join(*configDirFlag, "nodeagent.yaml")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		panic(err)
	}

	if err := cfg.EnsureDirectories(); err != nil {
		panic(err)
	}

	log, err := logger.New()
	if err != nil {
		panic(err)
	}
	defer logger.Sync(log)
	logger.ReplaceGlobals(log)
	agentPatchJournal, err = openPatchJournal(filepath.Join(filepath.Dir(cfg.StateFile), "patch-execution-journal.json"))
	if err != nil {
		log.Fatal("cannot initialize durable patch execution journal", zap.Error(err))
	}
	patchOfflineRoot = offlineStagingRoot
	patchOnlineConfigPath, err = filepath.Abs(*cfgPath)
	if err != nil {
		log.Fatal("cannot resolve existing agent configuration", zap.Error(err))
	}

	runtimeSettings := agentruntime.Resolve(cfg.AgentRuntime.Profile)
	log.Info("agent runtime profile selected",
		zap.String("requested_profile", runtimeSettings.RequestedProfile),
		zap.String("active_profile", runtimeSettings.ActiveProfile),
		zap.String("goos", runtimeSettings.GOOS),
		zap.Bool("procmon", runtimeSettings.ProcmonEnabled),
		zap.Bool("netflow", runtimeSettings.NetflowEnabled),
		zap.Bool("fileaccess_default", runtimeSettings.FileAccessDefaultEnabled),
	)

	hooksService := hooks.NewService(log, cfg.Hooks)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Prefer per-node token (issued at enrollment) over bootstrap token.
	// Node token works through any TLS-terminating proxy without mTLS.
	agentToken := cfg.NodeToken
	if agentToken == "" {
		agentToken = cfg.BootstrapToken
	}
	client, err := api.NewClient(cfg.APIURL, cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.CACertFile, agentToken)
	if err != nil {
		log.Fatal("api client init failed", zap.Error(err))
	}
	registrar := registration.NewRegistrar(client, log)

	sysInfo := util.GatherSystemInfo()
	req := &registration.RegisterRequest{
		BootstrapToken: cfg.BootstrapToken,
		Hostname:       sysInfo.Hostname,
		OS:             sysInfo.OS,
		Arch:           sysInfo.Arch,
		PublicIP:       sysInfo.PublicIP,
		Fingerprint:    sysInfo.Fingerprint,
	}
	state, err := registrar.Register(ctx, req, cfg.StateFile)
	if err != nil {
		log.Fatal("registration failed", zap.Error(err))
	}
	patchAgentNodeID = state.NodeID
	emitHook(ctx, hooksService, log, "agent.registration.success", state.NodeID, map[string]any{
		"hostname": sysInfo.Hostname,
	})

	// Start configured local log collectors before network-dependent wizard
	// and connector discovery steps, so an enrolled agent can collect offline.
	durabilityDir := filepath.Dir(cfg.StateFile)
	telemetrySvc := telemetry.New(client, log, hooksService)
	eventStream := eventstream.NewStream(8192)
	telemetrySvc.WithEventStream(eventStream)
	telemetrySvc.WithDurability(telemetry.DurabilityOptions{
		LogSpoolDir: filepath.Join(durabilityDir, "log-spool"), LogSpoolMaxBytes: 256 << 20,
		LogCursorDir: filepath.Join(durabilityDir, "log-cursors"),
	})
	if len(cfg.TelemetryPrefs.Triggers) > 0 {
		telemetrySvc.LoadTriggers(cfg.TelemetryPrefs.Triggers)
	}
	if cfg.TelemetryPrefs.CollectLogs {
		telemetrySvc.StartLogCollection(ctx, state.NodeID, cfg.TelemetryPrefs.LogSources)
	}

	wiz := wizard.NewRunner(log, cfg, client, state.NodeID, hooksService)
	if err := wiz.Run(ctx); err != nil {
		emitHook(ctx, hooksService, log, "wizard.run.failed", state.NodeID, map[string]any{"error": err.Error()})
		log.Fatal("wizard failed", zap.Error(err))
	}
	emitHook(ctx, hooksService, log, "wizard.run.completed", state.NodeID, nil)

	policySyncer, err := policy.NewSyncer(client, log, policy.Options{
		PolicyDir:     cfg.PolicyDir,
		PublicKeyPath: cfg.Policy.PublicKeyFile,
		MetadataPath:  cfg.Policy.MetadataFile,
	})
	if err != nil {
		log.Fatal("policy syncer init failed", zap.Error(err))
	}
	var scannerSvc scanner.Runner
	if cfg.Scanner.Enabled && cfg.Scanner.UseRealScan {
		fallbackScanner := scanner.NewBuiltinScanner(log, scanner.Options{
			Timeout:       cfg.Scanner.Timeout,
			Shell:         cfg.Scanner.Shell,
			MaxConcurrent: cfg.Scanner.MaxConcurrent,
		})
		multiScanner := scanner.NewMultiScanner(log, fallbackScanner)
		for _, preferred := range cfg.Scanner.Preferred {
			if adapter, ok := multiScanner.GetAdapter(preferred); ok && adapter.IsAvailable() {
				log.Info("using scanner adapter", zap.String("adapter", preferred))
			}
		}
		scannerSvc = multiScanner
	} else {
		scannerSvc = scanner.NewBuiltinScanner(log, scanner.Options{
			Timeout:       cfg.Scanner.Timeout,
			Shell:         cfg.Scanner.Shell,
			MaxConcurrent: cfg.Scanner.MaxConcurrent,
		})
	}

	// ---- Phase 2/2.5/2.6/3 collectors ------------------------------------
	// Buffered eventstream is fed by procmon, netflow, fileaccess, and
	// dbquery; the batcher gzips + posts to /api/v1/events/ingest. Smart
	// filters keep cardinality bounded.
	correlator := eventstream.NewCorrelator(2 * time.Second)
	batcher := eventstream.NewBatcher(client, eventStream, log, eventstream.BatcherOptions{
		Stamp:         correlator.Stamp,
		SpoolDir:      filepath.Join(durabilityDir, "event-spool"),
		SpoolMaxBytes: 256 << 20,
	})
	go batcher.Run(ctx)

	collectors := newCollectorRuntime(ctx, log)

	if runtimeSettings.ProcmonEnabled {
		procCollector := procmon.New(eventStream, log, procmon.Options{
			Interval: runtimeSettings.ProcmonInterval,
			TopK:     runtimeSettings.ProcmonTopK,
			NodeID:   state.NodeID,
			TenantID: state.TenantID,
		})
		collectors.Register("procmon", procCollector.Run, func() string { return "gopsutil" })
		collectors.Start("procmon")
	} else {
		collectors.MarkDisabled("procmon", "runtime profile disabled", func() string { return "none" })
	}

	netflowMgr := netflow.NewManager(eventStream, log, netflow.Options{
		NodeID:            state.NodeID,
		TenantID:          state.TenantID,
		PollInterval:      runtimeSettings.NetflowPollInterval,
		SummaryDrainEvery: runtimeSettings.NetflowDrainEvery,
		SummaryAge:        runtimeSettings.NetflowSummaryAge,
		MaxSummaryBuckets: runtimeSettings.NetflowMaxBuckets,
		FilterCfg: netflow.FilterConfig{
			CaptureExternal:         true,
			CaptureInternalSummary:  true,
			CaptureListeningChanges: true,
			AlwaysCaptureThreat:     true,
		},
	})
	if runtimeSettings.NetflowEnabled {
		collectors.Register("netflow", netflowMgr.Run, netflowMgr.Name)
		collectors.Start("netflow")
	} else {
		collectors.MarkDisabled("netflow", "runtime profile disabled", netflowMgr.Name)
	}

	fileMgr := fileaccess.NewManager(eventStream, log, fileaccess.Options{
		NodeID:    state.NodeID,
		TenantID:  state.TenantID,
		FilterCfg: fileaccess.DefaultFilterConfig(),
	})
	collectors.RegisterWithPrerequisite("fileaccess", fileMgr.Run, fileMgr.BackendName, fileMgr.UnavailableReason)
	if runtimeSettings.FileAccessDefaultEnabled {
		collectors.Start("fileaccess")
	}

	dbMgr := dbquery.NewManager(eventStream, log, dbquery.Options{
		NodeID:   state.NodeID,
		TenantID: state.TenantID,
		Targets:  dbQueryTargetsFromConfig(cfg.DBQuery.Targets),
	})
	dbMgr.SetCaptureQueryText(cfg.DBQuery.CaptureQueryText)
	collectors.Register("dbquery", dbMgr.Run, func() string { return "policy-gated" })
	if runtimeSettings.DBQueryDefaultEnabled {
		collectors.Start("dbquery")
	}

	if cfg.ContentPackCollector.Enabled {
		contentPackCollectorVersion := strings.TrimSpace(cfg.ContentPackCollector.Version)
		if contentPackCollectorVersion == "" {
			contentPackCollectorVersion = agentVersion
		}
		contentPackCollector := newContentPackEdgeCollectorWrapper(client, log, contentPackEdgeCollectorOptions{
			TenantID:         state.TenantID,
			CollectorID:      cfg.ContentPackCollector.CollectorID,
			Kind:             cfg.ContentPackCollector.Kind,
			Version:          contentPackCollectorVersion,
			Token:            cfg.ContentPackCollector.Token,
			ConfigPath:       cfg.ContentPackCollector.ConfigPath,
			StateFile:        cfg.ContentPackCollector.StateFile,
			MetricsEndpoint:  cfg.ContentPackCollector.MetricsEndpoint,
			MetricsTimeout:   cfg.ContentPackCollector.MetricsTimeout,
			PollInterval:     cfg.ContentPackCollector.PollInterval,
			ApplyTimeout:     cfg.ContentPackCollector.ApplyTimeout,
			ValidateCommand:  cfg.ContentPackCollector.ValidateCommand,
			ReloadCommand:    cfg.ContentPackCollector.ReloadCommand,
			SuperviseCommand: cfg.ContentPackCollector.SuperviseCommand,
		})
		if err := contentPackCollector.Validate(); err != nil {
			log.Warn("content pack collector wrapper disabled", zap.Error(err))
			collectors.MarkDisabled("content-pack-collector", err.Error(), contentPackCollector.Backend)
		} else {
			collectors.Register("content-pack-collector", contentPackCollector.Run, contentPackCollector.Backend)
			collectors.Start("content-pack-collector")
		}
	}

	if cfg.AppDependencies.Enabled {
		collectors.Register("app-dependencies", func(cctx context.Context) {
			runAppDependencyCollector(cctx, client, log, appDependencyCollectorOptions{
				appDependencyScanOptions: appDependencyScanOptions{
					ScanRoots:              cfg.AppDependencies.ScanRoots,
					IncludeDevDependencies: cfg.AppDependencies.IncludeDevDependencies,
					MaxDepth:               cfg.AppDependencies.MaxDepth,
					MaxManifests:           cfg.AppDependencies.MaxManifests,
					MaxFileBytes:           cfg.AppDependencies.MaxFileBytes,
				},
				Interval: cfg.AppDependencies.ScanInterval,
				NodeID:   state.NodeID,
			})
		}, func() string { return "manifest-sbom" })
		collectors.Start("app-dependencies")
	} else {
		collectors.MarkDisabled("app-dependencies", "app dependency inventory disabled", func() string { return "manifest-sbom" })
	}

	collectorStateSnapshot := func() []collectorStateReport {
		states := collectors.Snapshot()
		for _, state := range telemetrySvc.LogSourceStates() {
			states = append(states, collectorStateReport{
				Name:          "logs/" + state.Name,
				State:         state.State,
				Backend:       state.Backend,
				BackoffReason: state.BackoffReason,
			})
		}
		return states
	}
	configureHeartbeatRuntime(runtimeSettings, eventStream, collectorStateSnapshot, func() (int, uint64) {
		stats := netflowMgr.Stats()
		return stats.SummaryBuckets, stats.SummaryEvicted
	}, func() agentSpoolRuntimeStats {
		eventStats, _ := batcher.SpoolStats()
		logStats, _ := telemetrySvc.LogSpoolStats()
		return agentSpoolRuntimeStats{Event: eventStats, Logs: logStats}
	})

	// Bastion SSH tunnel — when enabled the agent listens for
	// mTLS-authenticated bastion connections and forwards bytes to local
	// sshd. Each session emits bastion.session.{open,close} events so the
	// forensic timeline cross-links to the connection rows by
	// bastion_session_id.
	if cfg.SSHTunnel.Enabled {
		emitter := bastionEmitter(eventStream, state.NodeID, "" /* tenantID populated by ingest */)
		if err := startSSHTunnel(ctx, log, sshTunnelConfig{
			ListenAddr:     cfg.SSHTunnel.ListenAddr,
			ClientCAFile:   cfg.SSHTunnel.ClientCAFile,
			ServerCertFile: cfg.SSHTunnel.ServerCertFile,
			ServerKeyFile:  cfg.SSHTunnel.ServerKeyFile,
			UpstreamAddr:   cfg.SSHTunnel.UpstreamAddr,
			EmitSession:    emitter,
		}); err != nil {
			log.Warn("ssh tunnel disabled", zap.Error(err))
		}
	}

	// Telemetry log-spike publish path — wires the spike detector through
	// the eventstream so log.spike events land in Doris/UI, not just the
	// local hooks subsystem.
	configureLogDumpSource(telemetrySvc)
	activeLogSourcesMu := sync.Mutex{}
	activeLogSources := append([]config.LogSourceConfig(nil), cfg.TelemetryPrefs.LogSources...)
	snapshotActiveLogSources := func() []config.LogSourceConfig {
		activeLogSourcesMu.Lock()
		defer activeLogSourcesMu.Unlock()
		return append([]config.LogSourceConfig(nil), activeLogSources...)
	}
	appendActiveLogSources := func(sources []config.LogSourceConfig) {
		if len(sources) == 0 {
			return
		}
		activeLogSourcesMu.Lock()
		defer activeLogSourcesMu.Unlock()
		activeLogSources = append(activeLogSources, sources...)
	}
	if cfg.TelemetryPrefs.CollectLogs {
		// Begin the locally configured collectors before contacting the control
		// plane. Connector discovery can block while delivery is unavailable.
		appendActiveLogSources(fetchApprovedConnectorLogSources(ctx, client, log.Named("connector-discovery"), state.NodeID, snapshotActiveLogSources()))
		if cfg.TelemetryPrefs.AutoDiscoverLogSources {
			services := collectServices(log.Named("connector-discovery"))
			cacheConnectorServices(services)
			appendActiveLogSources(connectorDiscoveryLogSources(log.Named("connector-discovery"), snapshotActiveLogSources(), services))
		}
		telemetrySvc.AddLogSources(ctx, state.NodeID, snapshotActiveLogSources())
	}

	meshMgr := mesh.New(log, client, mesh.Options{
		Enabled:        cfg.Mesh.Enabled,
		CoordinatorURL: cfg.Mesh.CoordinatorURL,
		AuthToken:      cfg.Mesh.AuthToken,
		Namespace:      cfg.Mesh.Namespace,
		PrivateCIDR:    cfg.Mesh.PrivateCIDR,
		RelayNodes:     cfg.Mesh.RelayNodes,
		StateFile:      cfg.Mesh.StateFile,
		PollInterval:   cfg.Mesh.PollInterval,
		KeyRotation:    cfg.Mesh.KeyRotation,
		NodeID:         state.NodeID,
	})
	if err := meshMgr.EnsureState(); err != nil {
		log.Fatal("mesh state init failed", zap.Error(err))
	}
	emitHook(ctx, hooksService, log, "mesh.state.ready", state.NodeID, map[string]any{"namespace": cfg.Mesh.Namespace})
	meshMgr.Start(ctx)

	provEngine := provisioning.NewEngine(log, client, provisioning.Options{
		Template:        cfg.Provisioning.Template,
		Provider:        cfg.Provisioning.Provider,
		Baselines:       cfg.Provisioning.Baselines,
		AutoRemediation: cfg.Provisioning.AutoRemediation,
	})

	complianceEngine := compliance.NewEngine(log, client, compliance.Options{
		Region:         cfg.Compliance.Region,
		RuleSets:       cfg.Compliance.RuleSets,
		Certifications: cfg.Compliance.Certifications,
		AutoApply:      cfg.Compliance.AutoApplyTemplates,
	})

	var sessionRecordingSvc *sessionrecording.Service
	if cfg.SessionRecording.Enabled {
		sessionRecordingSvc = sessionrecording.NewService(log, client, state.NodeID, sessionrecording.Config{
			Enabled:        cfg.SessionRecording.Enabled,
			Backend:        cfg.SessionRecording.Backend,
			StoragePath:    cfg.SessionRecording.StoragePath,
			RetentionDays:  cfg.SessionRecording.RetentionDays,
			MaxSizeMB:      cfg.SessionRecording.MaxSizeMB,
			Compress:       cfg.SessionRecording.Compress,
			UploadInterval: cfg.SessionRecording.UploadInterval,
			SessionTypes:   cfg.SessionRecording.SessionTypes,
			RecordSSH:      cfg.SessionRecording.RecordSSH,
			RecordTerminal: cfg.SessionRecording.RecordTerminal,
			RecordCommands: cfg.SessionRecording.RecordCommands,
			TlogPath:       cfg.SessionRecording.TlogPath,
			AuditxPath:     cfg.SessionRecording.AuditxPath,
		})
		log.Info("session recording service initialized", zap.Bool("enabled", true))
		emitHook(ctx, hooksService, log, "session_recording.initialized", state.NodeID, map[string]any{
			"backend": cfg.SessionRecording.Backend,
		})
		_ = sessionRecordingSvc
	}

	accessMgr := access.NewManager(log, client, access.Options{
		Provider:     access.ProviderType(cfg.Access.Provider),
		SyncInterval: cfg.Access.SyncInterval,
		DefaultRole:  cfg.Access.DefaultRole,
		APIEndpoint:  cfg.Access.APIEndpoint,
		NodeID:       state.NodeID,
	})
	if err := accessMgr.Sync(ctx); err != nil {
		log.Warn("initial access sync failed", zap.Error(err))
		emitHook(ctx, hooksService, log, "access.sync.failed", state.NodeID, map[string]any{"error": err.Error()})
	} else {
		emitHook(ctx, hooksService, log, "access.sync.completed", state.NodeID, nil)
	}

	secretStore := secrets.NewStore(log, client, secrets.Options{
		Backend:      secrets.BackendType(cfg.Secrets.Backend),
		Endpoint:     cfg.Secrets.Endpoint,
		Groups:       cfg.Secrets.Groups,
		SyncInterval: cfg.Secrets.SyncInterval,
		NodeID:       state.NodeID,
	})

	if err := secretStore.Sync(ctx); err != nil {
		log.Warn("initial secrets sync failed", zap.Error(err))
		emitHook(ctx, hooksService, log, "secrets.sync.failed", state.NodeID, map[string]any{"error": err.Error()})
	} else {
		emitHook(ctx, hooksService, log, "secrets.sync.completed", state.NodeID, nil)
	}
	sched := scheduler.New(log)

	if cfg.Intervals.Provisioning > 0 {
		if _, err := sched.AddInterval("provisioning", cfg.Intervals.Provisioning, func() {
			// Merge scheduler metadata with config and registration state
			metadata := map[string]string{
				"scheduler":    "true",
				"node_name":    cfg.NodeName,
				"generated_by": "control_one_scheduler",
			}
			for k, v := range cfg.Provisioning.Metadata {
				metadata[k] = v
			}
			if state.Metadata != nil {
				for k, v := range state.Metadata {
					metadata[k] = v
				}
			}

			if err := provEngine.ApplyTemplate(ctx, state.NodeID, metadata); err != nil {
				log.Warn("apply provisioning template", zap.Error(err))
				emitHook(ctx, hooksService, log, "provisioning.template.failed", state.NodeID, map[string]any{"error": err.Error()})
			}
			if err := provEngine.RunBaselines(ctx, state.NodeID); err != nil {
				log.Warn("provisioning baselines", zap.Error(err))
				emitHook(ctx, hooksService, log, "provisioning.baselines.failed", state.NodeID, map[string]any{"error": err.Error()})
			}
			emitHook(ctx, hooksService, log, "provisioning.cycle.completed", state.NodeID, nil)
		}); err != nil {
			log.Fatal("schedule provisioning", zap.Error(err))
		}
	}

	if cfg.Intervals.PolicySync > 0 {
		if _, err := sched.AddInterval("policy-sync", cfg.Intervals.PolicySync, func() {
			pset, err := policySyncer.FetchAndPersist(ctx, state.NodeID)
			if err != nil {
				log.Warn("policy sync failed", zap.Error(err))
				emitHook(ctx, hooksService, log, "policy.sync.failed", state.NodeID, map[string]any{"error": err.Error()})
				return
			}
			log.Info("policy sync complete", zap.Int("policies", len(pset.Policies)))
			emitHook(ctx, hooksService, log, "policy.sync.completed", state.NodeID, map[string]any{"count": len(pset.Policies)})
		}); err != nil {
			log.Fatal("schedule policy sync", zap.Error(err))
		}
	}

	// Realtime subscriber: when the control plane emits policy.updated for this
	// tenant/node, refetch immediately instead of waiting for the polling cron.
	if state.TenantID != "" {
		sub, err := events.New(client, log, events.Options{
			TenantID: state.TenantID,
			NodeID:   state.NodeID,
			Topics:   []string{"policy.updated", "rule.triggered"},
			Handler: func(hctx context.Context, ev events.Event) {
				switch ev.Topic {
				case "policy.updated":
					if pset, err := policySyncer.FetchAndPersist(hctx, state.NodeID); err != nil {
						log.Warn("realtime policy refresh failed", zap.Error(err))
					} else {
						log.Info("realtime policy refresh", zap.Int("policies", len(pset.Policies)))
					}
				}
			},
		})
		if err != nil {
			log.Warn("event subscriber init", zap.Error(err))
		} else {
			go sub.Run(ctx)
		}
	}

	// runComplianceScan collects security facts, merges scanner results, and
	// evaluates policies against the control plane. Called on first startup and
	// on every cfg.Intervals.Scan tick thereafter.
	runComplianceScan := func() {
		policies, err := policySyncer.LoadCached()
		if err != nil {
			log.Warn("load cached policies", zap.Error(err))
			emitHook(ctx, hooksService, log, "compliance.scan.skipped", state.NodeID, map[string]any{"error": err.Error()})
			return
		}
		results, err := scannerSvc.Run(ctx, policies)
		if err != nil {
			log.Warn("run compliance scan", zap.Error(err))
			emitHook(ctx, hooksService, log, "compliance.scan.failed", state.NodeID, map[string]any{"error": err.Error()})
			return
		}
		ruleMap := make(map[string]string, len(policies)+32)
		for _, rule := range policies {
			ruleMap[rule.ID] = rule.Check
		}

		// Collect host security facts and inject them as evaluation facts.
		// The server-side JSON-DSL evaluator reads these from the policies map.
		secFacts := securityfacts.Collect(ctx)
		for k, v := range secFacts {
			ruleMap[k] = v
		}

		useRealScan := cfg.Scanner.UseRealScan && cfg.Scanner.Enabled
		if useRealScan {
			ruleMap["use_real_scan"] = "true"
		}

		if compResults, err := complianceEngine.Evaluate(ctx, state.NodeID, ruleMap); err != nil {
			log.Warn("compliance evaluation", zap.Error(err))
			emitHook(ctx, hooksService, log, "compliance.evaluate.failed", state.NodeID, map[string]any{"error": err.Error()})
			return
		} else if len(compResults) > 0 {
			log.Info("compliance evaluation complete", zap.Int("rules", len(compResults)))
			emitHook(ctx, hooksService, log, "compliance.evaluate.completed", state.NodeID, map[string]any{"rules": len(compResults)})
		}
		telemetrySvc.SendCompliance(ctx, state.NodeID, results)
		emitHook(ctx, hooksService, log, "telemetry.compliance.sent", state.NodeID, map[string]any{"checks": len(results)})
	}

	// Run an immediate compliance scan on first startup so the node transitions
	// out of enrollment_pending quickly (doesn't wait for the first interval tick).
	go func() {
		// Brief delay so the scheduler and policy syncer are fully ready.
		time.Sleep(10 * time.Second)
		log.Info("running initial compliance scan")
		runComplianceScan()
	}()

	if cfg.Intervals.Scan > 0 {
		if _, err := sched.AddInterval("compliance-scan", cfg.Intervals.Scan, runComplianceScan); err != nil {
			log.Fatal("schedule compliance scan", zap.Error(err))
		}
	}

	metricsInterval := cfg.TelemetryPrefs.MetricsInterval
	if metricsInterval <= 0 {
		metricsInterval = cfg.Intervals.Telemetry
	}
	if metricsInterval <= 0 {
		metricsInterval = time.Minute
	}
	if _, err := sched.AddInterval("telemetry-metrics", metricsInterval, func() {
		snapshot := util.CollectHostMetricSnapshotWithOptions(util.HostMetricOptions{
			HealthProbeTargets: cfg.TelemetryPrefs.HealthProbeTargets,
			HealthProbeCount:   cfg.TelemetryPrefs.HealthProbeCount,
			HealthProbeTimeout: cfg.TelemetryPrefs.HealthProbeTimeout,
			DiskHealthDevices:  cfg.TelemetryPrefs.DiskHealthDevices,
		})
		samples := make([]telemetry.MetricSample, 0, len(snapshot.Samples))
		for _, sample := range snapshot.Samples {
			samples = append(samples, telemetry.MetricSample{
				Name:   sample.Name,
				Value:  sample.Value,
				Labels: sample.Labels,
			})
		}
		telemetrySvc.SendMetricBatch(ctx, state.NodeID, telemetry.MetricBatch{
			Metrics: snapshot.Metrics,
			Samples: samples,
		})
		emitHook(ctx, hooksService, log, "telemetry.metrics.sent", state.NodeID, map[string]any{"components": len(snapshot.Metrics) + len(samples)})
	}); err != nil {
		log.Fatal("schedule telemetry", zap.Error(err))
	}

	if cfg.Access.SyncInterval > 0 {
		if _, err := sched.AddInterval("access-sync", cfg.Access.SyncInterval, func() {
			if err := accessMgr.Sync(ctx); err != nil {
				log.Warn("access sync failed", zap.Error(err))
				emitHook(ctx, hooksService, log, "access.sync.failed", state.NodeID, map[string]any{"error": err.Error()})
			} else {
				emitHook(ctx, hooksService, log, "access.sync.completed", state.NodeID, nil)
			}
		}); err != nil {
			log.Fatal("schedule access sync", zap.Error(err))
		}
	}

	if cfg.Secrets.SyncInterval > 0 {
		if _, err := sched.AddInterval("secrets-sync", cfg.Secrets.SyncInterval, func() {
			if err := secretStore.Sync(ctx); err != nil {
				log.Warn("secrets sync failed", zap.Error(err))
				emitHook(ctx, hooksService, log, "secrets.sync.failed", state.NodeID, map[string]any{"error": err.Error()})
			} else {
				emitHook(ctx, hooksService, log, "secrets.sync.completed", state.NodeID, nil)
			}
		}); err != nil {
			log.Fatal("schedule secrets sync", zap.Error(err))
		}
	}

	if runtimeSettings.LegacyTelemetryHeartbeat {
		if _, err := sched.AddInterval("heartbeat", cfg.Intervals.Heartbeat, func() {
			telemetrySvc.SendHeartbeat(ctx, state.NodeID, uuid.NewString())
			emitHook(ctx, hooksService, log, "telemetry.heartbeat.sent", state.NodeID, nil)
		}); err != nil {
			log.Fatal("schedule heartbeat", zap.Error(err))
		}
	}

	// Control-plane heartbeat — POSTs to /api/v1/nodes/:id/heartbeat so the
	// server can bump last_seen_at and, combined with the first compliance
	// scan, transition the node out of enrollment_pending. Sprint 2 Pillar
	// 1.7/1.8. Distinct from the telemetry heartbeat above: that one writes
	// to the telemetry table; this one drives the node state machine.
	var approvedLogSourcesApplier ApprovedLogSourcesApplier
	if cfg.TelemetryPrefs.CollectLogs {
		approvedLogSourcesApplier = func(cctx context.Context, items []approvedConnectorLogSourceDTO) {
			sources := approvedConnectorLogSourcesFromDTOs(log.Named("connector-discovery"), items, snapshotActiveLogSources())
			if len(sources) == 0 {
				return
			}
			started := telemetrySvc.AddLogSources(cctx, state.NodeID, sources)
			if started == 0 {
				return
			}
			appendActiveLogSources(sources)
			log.Named("connector-discovery").Info("hot-loaded approved connector log sources", zap.Int("count", started))
		}
	}
	startControlPlaneHeartbeat(ctx, client, log, state.NodeID, cfg.Intervals.Heartbeat,
		makeFilterApplier(log.Named("policy"), collectors, netflowMgr, fileMgr, dbMgr),
		makeNetworkPolicyApplierWithOptions(log.Named("network-policy"), networkPolicyApplierOptions{
			PublicKeyPath: cfg.Policy.PublicKeyFile,
			Enforce:       strings.EqualFold(strings.TrimSpace(cfg.NetworkPolicy.EnforcementMode), "enforce"),
			StateDir:      filepath.Dir(cfg.StateFile),
		}),
		approvedLogSourcesApplier,
		NewDefaultSelfUpdater(state.NodeID, filepath.Dir(cfg.StateFile)))

	// Service inventory — feeds node_services and the per-tenant knowledge
	// graph. Independent loop: a slow ss/lsof scan must never delay liveness.
	if runtimeSettings.ServicesInterval > 0 {
		collectors.Register("services", func(cctx context.Context) {
			runServiceCollector(cctx, client, log, state.NodeID, runtimeSettings.ServicesInterval, snapshotActiveLogSources)
		}, func() string { return runtime.GOOS })
		collectors.Start("services")
	} else {
		collectors.MarkDisabled("services", "runtime profile disabled", func() string { return "none" })
	}

	// DLP scanner - periodically scan for PII based on rules from control plane
	if cfg.DLP.Enabled && cfg.Intervals.DLP > 0 {
		dlpScanner := NewDLPScanner(client, log.Named("dlp"), state.NodeID, state.TenantID, cfg.DLP.ScanPaths)
		if _, err := sched.AddInterval("dlp-scan", cfg.Intervals.DLP, func() {
			if err := dlpScanner.Run(ctx); err != nil {
				log.Warn("dlp scan failed", zap.Error(err))
				emitHook(ctx, hooksService, log, "dlp.scan.failed", state.NodeID, map[string]any{"error": err.Error()})
			} else {
				emitHook(ctx, hooksService, log, "dlp.scan.completed", state.NodeID, nil)
			}
		}); err != nil {
			log.Fatal("schedule dlp scan", zap.Error(err))
		}
		// Run initial scan after 30 seconds
		go func() {
			time.Sleep(30 * time.Second)
			if err := dlpScanner.Run(ctx); err != nil {
				log.Warn("initial dlp scan failed", zap.Error(err))
			}
		}()
	}

	sched.Start()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Info("shutdown signal received")
	sched.Stop(ctx)
}

// uninstallServiceHook is wired by build-tagged service_*.go files (owned by
// Worktree A) to tear down the platform-specific service manager registration.
// It is a package-level function variable so Worktree A can override it in
// init() without Worktree B needing to modify service_*.go.
//
// The default implementation emits a notice so the CLI still succeeds on
// platforms where the service teardown hasn't shipped yet.
var uninstallServiceHook = func() error {
	fmt.Println("  Service: no OS-level uninstaller registered; skipping service teardown")
	return nil
}

// runUninstall implements the `controlone-agent uninstall` subcommand used by
// the uninstall one-liner. It:
//
//  1. Calls the platform-specific uninstallServiceHook (set by Worktree A).
//  2. Optionally POSTs /api/v1/nodes/:id/retire using the cached client cert
//     so the control plane marks the node retired + eventually revokes the cert.
//  3. Removes the local config + data directories.
func runUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	configDir := fs.String("config-dir", defaultConfigDir(), "Config directory to remove")
	dataDir := fs.String("data-dir", defaultDataDir(), "Data directory to remove")
	apiURL := fs.String("api-url", "", "Control plane URL (overrides config if set)")
	nodeID := fs.String("node-id", "", "Node ID to retire server-side (overrides state file)")
	skipRetire := fs.Bool("skip-retire", false, "Skip POSTing the retire request")
	keepConfig := fs.Bool("keep-config", false, "Do not remove the config directory")

	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Println("  Running Control One agent uninstall...")

	if err := uninstallServiceHook(); err != nil {
		fmt.Fprintf(os.Stderr, "  [warn] service teardown: %v\n", err)
	}

	if !*skipRetire {
		if err := retireNodeIfPossible(*configDir, *dataDir, *apiURL, *nodeID); err != nil {
			fmt.Fprintf(os.Stderr, "  [warn] retire request: %v\n", err)
		}
	}

	// Best-effort removal of well-known local directories.
	targets := []string{*dataDir}
	if !*keepConfig {
		targets = append(targets, *configDir)
	}

	for _, target := range targets {
		if strings.TrimSpace(target) == "" {
			continue
		}
		if err := os.RemoveAll(target); err != nil {
			fmt.Fprintf(os.Stderr, "  [warn] remove %s: %v\n", target, err)
		} else {
			fmt.Printf("  Removed %s\n", target)
		}
	}

	fmt.Println("  Control One agent uninstall complete.")
	return nil
}

// retireNodeIfPossible loads the node_id + certs from local state and POSTs
// /api/v1/nodes/:id/retire. Any error is reported but does not fail the CLI
// — local cleanup always proceeds.
func retireNodeIfPossible(configDir, dataDir, apiURLOverride, nodeIDOverride string) error {
	nodeID := strings.TrimSpace(nodeIDOverride)
	apiURL := strings.TrimSpace(apiURLOverride)

	// Try to load node_id from state.json if not overridden.
	if nodeID == "" {
		statePath := filepath.Join(dataDir, "state.json")
		stateBytes, err := os.ReadFile(statePath) // #nosec G304 — admin-supplied dir
		if err == nil {
			var state struct {
				NodeID string `json:"node_id"`
			}
			if jErr := json.Unmarshal(stateBytes, &state); jErr == nil {
				nodeID = strings.TrimSpace(state.NodeID)
			}
		}
	}

	// Try to load api_url from nodeagent.yaml if not overridden.
	if apiURL == "" {
		configPath := filepath.Join(configDir, "nodeagent.yaml")
		if data, err := os.ReadFile(configPath); err == nil { // #nosec G304 — admin-supplied dir
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(line)
				if !strings.HasPrefix(trimmed, "api_url:") {
					continue
				}
				value := strings.TrimSpace(strings.TrimPrefix(trimmed, "api_url:"))
				value = strings.Trim(value, `"'`)
				apiURL = value
				break
			}
		}
	}

	if nodeID == "" || apiURL == "" {
		return errors.New("missing node_id or api_url; skipping server-side retire")
	}

	certDir := filepath.Join(dataDir, "certs")
	client, err := buildMTLSClient(
		filepath.Join(certDir, "client.crt"),
		filepath.Join(certDir, "client.key"),
		filepath.Join(certDir, "ca.crt"),
	)
	if err != nil {
		return fmt.Errorf("build mTLS client: %w", err)
	}

	endpoint := strings.TrimRight(apiURL, "/") + "/api/v1/nodes/" + nodeID + "/retire"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(nil))
	if err != nil {
		return fmt.Errorf("build retire request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("post retire: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("retire endpoint returned HTTP %d", resp.StatusCode)
	}
	fmt.Printf("  Control plane notified (node %s retired).\n", nodeID)
	return nil
}

func buildMTLSClient(certFile, keyFile, caCertFile string) (*http.Client, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}

	pool := x509.NewCertPool()
	if data, err := os.ReadFile(caCertFile); err == nil { // #nosec G304 — admin-supplied path
		pool.AppendCertsFromPEM(data)
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pair},
			RootCAs:      pool,
		},
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, nil
}

func defaultConfigDir() string {
	home, _ := os.UserHomeDir()
	return platformConfigDir(runtime.GOOS, os.Getenv("ProgramData"), home, os.Geteuid() == 0)
}

func defaultDataDir() string {
	home, _ := os.UserHomeDir()
	return platformDataDir(runtime.GOOS, os.Getenv("ProgramData"), home, os.Geteuid() == 0)
}

func platformConfigDir(goos, programData, home string, root bool) string {
	switch goos {
	case "windows":
		if strings.TrimSpace(programData) == "" {
			programData = `C:\ProgramData`
		}
		return strings.TrimRight(programData, `\\/`) + `\ControlOne`
	case "darwin":
		if root || strings.TrimSpace(home) == "" {
			return "/Library/Application Support/ControlOne"
		}
		return path.Join(home, "Library", "Application Support", "ControlOne")
	default:
		return "/etc/control-one"
	}
}

func platformDataDir(goos, programData, home string, root bool) string {
	if goos != "windows" && goos != "darwin" {
		return "/var/lib/control-one/nodeagent"
	}
	configDir := platformConfigDir(goos, programData, home, root)
	if goos == "windows" {
		return configDir + `\nodeagent`
	}
	return path.Join(configDir, "nodeagent")
}

func dbQueryTargetsFromConfig(configured []config.DBQueryTargetConfig) []dbquery.Target {
	if len(configured) == 0 {
		return nil
	}
	targets := make([]dbquery.Target, 0, len(configured))
	for _, item := range configured {
		engine := dbquery.Engine(strings.ToLower(strings.TrimSpace(item.Engine)))
		switch engine {
		case dbquery.EnginePostgres, dbquery.EngineMySQL, dbquery.EngineMSSQL:
		default:
			continue
		}
		dsn := strings.TrimSpace(item.DSN)
		if dsn == "" || item.Disabled {
			continue
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = string(engine)
		}
		targets = append(targets, dbquery.Target{
			Name:           name,
			Engine:         engine,
			DSN:            dsn,
			ScrapeInterval: item.ScrapeInterval,
			Disabled:       item.Disabled,
		})
	}
	return targets
}

func emitHook(parent context.Context, publisher hooks.Publisher, log *zap.Logger, eventID, subject string, payload map[string]any) {
	if publisher == nil {
		return
	}
	if payload == nil {
		payload = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	evt := &hooks.Event{
		EventID:   eventID,
		Source:    "nodeagent",
		Subject:   subject,
		Payload:   payload,
		Metadata:  map[string]string{"component": "nodeagent"},
		Timestamp: time.Now().UTC(),
	}
	if err := publisher.PublishEvent(ctx, evt); err != nil && !errors.Is(err, context.Canceled) {
		log.Debug("hook publish failed", zap.String("event_id", eventID), zap.Error(err))
	}
}
