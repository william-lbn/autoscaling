package main

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/neondatabase/autoscaling/pkg/neonvm/guestclock"
	"github.com/prometheus/client_golang/prometheus"
)

// 只测本 Runner 私有链路上原 Guest 的时钟。这里的结果不参与签发、验签及资源所有权判断。
type guestClockSample struct {
	lower, upper float64
	observed     time.Time
}

func measureGuestDate(start, end, guest time.Time) (guestClockSample, bool) {
	elapsed := end.Sub(start)
	wall := end.Round(0).Sub(start.Round(0))
	if elapsed < 0 || elapsed > time.Second || wall < 0 || math.Abs((elapsed-wall).Seconds()) > 0.02 {
		return guestClockSample{}, false
	}
	// HTTP Date 只精确到整秒。保留双边区间，避免将网络往返及截断误算作漂移。
	return guestClockSample{lower: guest.Sub(end).Seconds(), upper: guest.Add(time.Second).Sub(start).Seconds(), observed: end}, true
}

type guestClockObserver struct {
	host      *prometheus.Desc
	hostError *prometheus.Desc
	mu        sync.RWMutex
	sample    guestClockSample
	valid     *prometheus.Desc
	offset    *prometheus.Desc
}

func newGuestClockObserver() *guestClockObserver {
	return &guestClockObserver{
		host:      prometheus.NewDesc("neonvm_guest_clock_host_synchronized", "Whether the node kernel reports synchronized time within the Guest clock source error limit.", nil, nil),
		hostError: prometheus.NewDesc("neonvm_guest_clock_host_max_error_seconds", "Maximum node clock error reported by the synchronized node kernel.", nil, nil),
		valid:     prometheus.NewDesc("neonvm_guest_clock_observation_valid", "Whether the private Guest HTTP Date produced a fresh bounded observation.", nil, nil),
		offset:    prometheus.NewDesc("neonvm_guest_clock_offset_seconds", "Bound on Guest wall clock minus Runner wall clock, including transport and HTTP Date precision.", []string{"bound"}, nil),
	}
}

func (o *guestClockObserver) Describe(c chan<- *prometheus.Desc) {
	c <- o.valid
	c <- o.offset
	c <- o.host
	c <- o.hostError
}

func (o *guestClockObserver) Collect(c chan<- prometheus.Metric) {
	if errorBound, ok := guestclock.NodeUncertainty(); ok {
		c <- prometheus.MustNewConstMetric(o.host, prometheus.GaugeValue, 1)
		c <- prometheus.MustNewConstMetric(o.hostError, prometheus.GaugeValue, errorBound.Seconds())
	} else {
		c <- prometheus.MustNewConstMetric(o.host, prometheus.GaugeValue, 0)
	}
	o.mu.RLock()
	s := o.sample
	o.mu.RUnlock()
	fresh := !s.observed.IsZero() && time.Since(s.observed) <= 10*time.Second
	if !fresh {
		c <- prometheus.MustNewConstMetric(o.valid, prometheus.GaugeValue, 0)
		return
	}
	c <- prometheus.MustNewConstMetric(o.valid, prometheus.GaugeValue, 1)
	c <- prometheus.MustNewConstMetric(o.offset, prometheus.GaugeValue, s.lower, "lower")
	c <- prometheus.MustNewConstMetric(o.offset, prometheus.GaugeValue, s.upper, "upper")
}

func readGuestClock(ctx context.Context, client *http.Client, target string) guestClockSample {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return guestClockSample{}
	}
	req.Header.Set("Cache-Control", "no-store")
	start := time.Now()
	resp, err := client.Do(req)
	end := time.Now()
	if err != nil {
		return guestClockSample{}
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if err != nil || resp.StatusCode != http.StatusOK || len(resp.Header.Values("Date")) != 1 {
		return guestClockSample{}
	}
	date, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return guestClockSample{}
	}
	s, _ := measureGuestDate(start, end, date)
	return s
}

func (o *guestClockObserver) run(ctx context.Context) {
	_, guest, _, err := calcIPs(defaultNetworkCIDR)
	if err != nil {
		return
	}
	// 此 /30 链路由原 QEMU Runner 私有创建；禁用环境代理、重定向和跨 VM 的连接重用。
	transport := &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext}
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	target := "http://" + net.JoinHostPort(guest.String(), "25183") + "/cpu"
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		s := readGuestClock(ctx, client, target)
		o.mu.Lock()
		o.sample = s
		o.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
