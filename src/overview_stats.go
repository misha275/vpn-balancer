package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var receivedHTTP atomic.Uint64
var sentHTTP atomic.Uint64

func sendHTTP(client *http.Client, request *http.Request) (*http.Response, error) {
	sentHTTP.Add(1)
	return client.Do(request)
}

func countHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHTTP.Add(1)
		next.ServeHTTP(w, r)
	})
}

type overviewCounters struct {
	at                                               time.Time
	cpu, diskRead, diskWrite, rx, tx, received, sent uint64
	hostRead, hostWrite                              uint64
}

func overviewNumber(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

func overviewRate(current, previous uint64, seconds float64) float64 {
	if current < previous || seconds <= 0 {
		return 0
	}
	return float64(current-previous) / seconds
}

func (c *Collector) sampleOverview(s *SysSample, now time.Time) {
	current := overviewCounters{at: now, received: receivedHTTP.Load(), sent: sentHTTP.Load()}
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil {
		current.cpu = uint64(usage.Utime.Nano() + usage.Stime.Nano())
	}
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		key, value, _ := strings.Cut(line, ":")
		if fields := strings.Fields(value); key == "VmRSS" && len(fields) > 0 {
			s.ProcessMemory = float64(overviewNumber(fields[0]) * 1024)
		}
	}
	io, _ := os.ReadFile("/proc/self/io")
	for _, line := range strings.Split(string(io), "\n") {
		key, value, _ := strings.Cut(line, ":")
		switch key {
		case "read_bytes":
			current.diskRead = overviewNumber(strings.TrimSpace(value))
		case "write_bytes":
			current.diskWrite = overviewNumber(strings.TrimSpace(value))
		}
	}
	net, _ := os.ReadFile("/proc/net/dev")
	for _, line := range strings.Split(string(net), "\n") {
		name, data, ok := strings.Cut(line, ":")
		fields := strings.Fields(data)
		if ok && strings.TrimSpace(name) != "lo" && len(fields) >= 16 {
			current.rx += overviewNumber(fields[0])
			current.tx += overviewNumber(fields[8])
		}
	}
	disks, _ := os.ReadFile("/proc/diskstats")
	for _, line := range strings.Split(string(disks), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		// Count whole physical devices to avoid counting both a device and its partitions.
		if _, err := os.Stat(filepath.Join("/sys/block", fields[2], "device")); err != nil {
			continue
		}
		current.hostRead += overviewNumber(fields[5]) * 512
		current.hostWrite += overviewNumber(fields[9]) * 512
	}
	old := c.prevOverview
	c.prevOverview = current
	if old.at.IsZero() {
		return
	}
	seconds := now.Sub(old.at).Seconds()
	s.ProcessCPU = overviewRate(current.cpu, old.cpu, seconds) / (1e7 * float64(c.static.CPUs))
	s.ProcessRead = overviewRate(current.diskRead, old.diskRead, seconds)
	s.ProcessWrite = overviewRate(current.diskWrite, old.diskWrite, seconds)
	s.HostRead = overviewRate(current.hostRead, old.hostRead, seconds)
	s.HostWrite = overviewRate(current.hostWrite, old.hostWrite, seconds)
	s.NetRX = overviewRate(current.rx, old.rx, seconds)
	s.NetTX = overviewRate(current.tx, old.tx, seconds)
	s.HTTPReceived = overviewRate(current.received, old.received, seconds)
	s.HTTPSent = overviewRate(current.sent, old.sent, seconds)
}
