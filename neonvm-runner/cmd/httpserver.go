package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"

	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
)

type cpuServerCallbacks struct {
	cpuWindow     *managedCPUWindow
	sample        func(context.Context) (*api.VCPUCgroup, error)
	clock         *guestClockObserver
	guestHugeHost func(context.Context, string) (*vmguard.GuestHugeHostObservation, error)
	migration     func(context.Context, string) (*vmguard.MigrationExecutionReadback, error)
	get           func(*zap.Logger) (*api.VCPUCgroup, int, error)
	set           func(context.Context, *zap.Logger, api.VCPUChange) (int, error)
	ready         func(*zap.Logger) bool
}

func listenForHTTPRequests(
	ctx context.Context,
	logger *zap.Logger,
	port int32,
	callbacks cpuServerCallbacks,
	wg *sync.WaitGroup,
	networkMonitoring bool,
) {
	defer wg.Done()
	mux := http.NewServeMux()
	loggerHandlers := logger.Named("http-handlers")
	cpuChangeLogger := loggerHandlers.Named("cpu_change")
	mux.HandleFunc("/cpu_change", func(w http.ResponseWriter, r *http.Request) {
		handleCPUChange(cpuChangeLogger, w, r, callbacks.set)
	})
	cpuCurrentLogger := loggerHandlers.Named("cpu_current")
	mux.HandleFunc("/cpu_current", func(w http.ResponseWriter, r *http.Request) {
		handleCPUCurrent(cpuCurrentLogger, w, r, callbacks)
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		if callbacks.ready(logger) {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	mux.HandleFunc("/guest_huge_host_source", func(w http.ResponseWriter, r *http.Request) {
		handleOriginalRunnerSource(w, r, callbacks.guestHugeHost, func(v *vmguard.GuestHugeHostObservation, nonce string) bool {
			return v.Challenge == nonce && v.Validate() == nil
		})
	})
	mux.HandleFunc("/migration_source", func(w http.ResponseWriter, r *http.Request) { handleMigrationSource(w, r, callbacks.migration) })
	if networkMonitoring || callbacks.clock != nil || callbacks.cpuWindow != nil {
		reg := prometheus.NewRegistry()
		if callbacks.cpuWindow != nil {
			reg.MustRegister(callbacks.cpuWindow)
		}
		if callbacks.clock != nil {
			reg.MustRegister(callbacks.clock)
		}
		var metrics *NetworkMonitoringMetrics
		if networkMonitoring {
			metrics = NewMonitoringMetrics(reg)
		}
		handler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{Registry: reg})
		mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			if metrics != nil {
				metrics.update(logger)
			}
			handler.ServeHTTP(w, r)
		})
	}
	server := http.Server{
		Addr:              fmt.Sprintf("0.0.0.0:%d", port),
		Handler:           mux,
		ReadTimeout:       5 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	errChan := make(chan error)
	go func() {
		errChan <- server.ListenAndServe()
	}()
	select {
	case err := <-errChan:
		if errors.Is(err, http.ErrServerClosed) {
			logger.Info("http server closed")
		} else if err != nil {
			logger.Fatal("http server exited with error", zap.Error(err))
		}
	case <-ctx.Done():
		err := server.Shutdown(context.Background())
		logger.Info("shut down http server", zap.Error(err))
	}
}

func handleCPUChange(
	logger *zap.Logger,
	w http.ResponseWriter,
	r *http.Request,
	set func(context.Context, *zap.Logger, api.VCPUChange) (int, error),
) {
	if r.Method != "POST" {
		logger.Error("unexpected method", zap.String("method", r.Method))
		w.WriteHeader(400)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(body) > 4096 {
		logger.Error("could not read bounded CPU body", zap.Error(err))
		w.WriteHeader(400)
		return
	}

	var parsed api.VCPUChange
	if err = json.Unmarshal(body, &parsed); err != nil {
		logger.Error("could not parse body", zap.Error(err))
		w.WriteHeader(400)
		return
	}

	// update cgroup
	logger.Info("got CPU update", zap.Float64("CPU", parsed.VCPUs.AsFloat64()))
	status, err := set(r.Context(), logger, parsed)
	if err != nil {
		logger.Error("could not set cgroup limit", zap.Error(err))
		if status == 0 {
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		return
	}

	w.WriteHeader(200)
}

func handleCPUCurrent(
	logger *zap.Logger,
	w http.ResponseWriter,
	r *http.Request,
	callbacks cpuServerCallbacks,
) {
	if r.Method != "GET" {
		logger.Error("unexpected method", zap.String("method", r.Method))
		w.WriteHeader(400)
		return
	}

	values, present := r.URL.Query()["observation_nonce"]
	if present && (len(values) != 1 || runnercpu.ValidateObservationNonce(values[0]) != nil) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	usage := r.Header.Values(api.CPUUsageHeader)
	if len(usage) != 0 && (len(usage) != 1 || usage[0] != api.CPUUsageVersion || !present) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var cpus *api.VCPUCgroup
	var err error
	status := http.StatusServiceUnavailable
	if len(usage) != 0 {
		// Never fall back to the reconciler. A requested sample is
		// disposable, whereas a regular read may complete a journal entry.
		w.Header().Set("Cache-Control", "no-store")
		if callbacks.sample == nil || r.Context().Err() != nil {
			w.WriteHeader(status)
			return
		}
		cpus, err = callbacks.sample(r.Context())
		if err != nil || r.Context().Err() != nil {
			w.WriteHeader(status)
			return
		}
	} else {
		cpus, status, err = callbacks.get(logger)
	}
	if err != nil {
		logger.Error("could not get cgroup quota", zap.Error(err))
		if status == 0 {
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		return
	}
	nonce := ""
	if present {
		if len(values) != 1 || runnercpu.ValidateObservationNonce(values[0]) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		nonce = values[0]
		if cpus == nil || cpus.Managed == nil || cpus.Managed.ObservedBootTimeNS == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// 不改原观察指针；仅在真实读取完成之后回显本次challenge。
		copyCPU := *cpus
		copyManaged := *cpus.Managed
		copyManaged.ObservationNonce = nonce
		copyCPU.Managed = &copyManaged
		cpus = &copyCPU
	}
	var resp any = cpus
	if len(usage) != 0 {
		// The nonce and the counter travel in one response. No cached or
		// pending sample can substitute for this original kernel read.
		if cpus.HistoricalGuest != nil || cpus.Managed.Pending || cpus.Managed.Generation <= 0 ||
			cpus.Managed.Validate() != nil || cpus.Usage.UsageUS == nil ||
			cpus.Usage.StartedBootTimeNS == 0 || cpus.Usage.StartedBootTimeNS > cpus.Managed.ObservedBootTimeNS {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		resp = api.CPUUsageResponse{Current: *cpus, Usage: cpus.Usage}
	}
	body, err := json.Marshal(resp)
	if err != nil {
		logger.Error("could not marshal body", zap.Error(err))
		w.WriteHeader(500)
		return
	}

	w.Header().Add("Content-Type", "application/json")
	w.Write(body) //nolint:errcheck // Not much to do with the error here. TODO: log it?
}
