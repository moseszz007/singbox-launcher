package warpscout

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"singbox-launcher/core/warp"
	"singbox-launcher/internal/debuglog"
	"singbox-launcher/internal/platform"
)

// Default protocols and option limits (mirror Android WarpScout.kt).
const (
	DefaultProtocol = "awg31"
	DefaultMasqueSNI = "consumer-masque.cloudflareclient.com"
)

var (
	validProtocols  = map[string]bool{"wg": true, "awg": true, "awg31": true, "masque": true, "masque-h2": true}
	validBestBy     = map[string]bool{"ping": true, "speed": true}
	validSweepModes = map[string]bool{"open": true, "all": true}
	validInner      = map[string]bool{"wg": true, "awg": true, "awg31": true}
	validGenI1      = map[string]bool{"quic": true, "dns": true, "sip": true, "stun": true, "random": true}
)

// ScanOptions - options passed to warpscout scan.
type ScanOptions struct {
	Protocol         string `json:"protocol"`
	IPv6             bool   `json:"ipv6"`
	Port             int    `json:"port"`
	TimeoutSec       int    `json:"timeoutSec"`
	Jobs             int    `json:"jobs"`
	SamplePerSubnet  int    `json:"samplePerSubnet"`
	Full             bool   `json:"full"`
	CustomTarget     string `json:"customTarget"`
	TunnelPingCount  int    `json:"tunnelPingCount"`
	PingTarget       string `json:"pingTarget"`
	SpeedTest        bool   `json:"speedTest"`
	BestBy           string `json:"bestBy"`
	SweepPorts       string `json:"sweepPorts"`
	ThroughEndpoint  string `json:"throughEndpoint"`
	InnerProtocol    string `json:"innerProtocol"`
	IncludeNodes     string `json:"includeNodes"`
	ExcludeNodes     string `json:"excludeNodes"`
	IncludeCountries string `json:"includeCountries"`
	ExcludeCountries string `json:"excludeCountries"`
	AWGJunkCount     int    `json:"awgJunkCount"`
	AWGJunkMin       int    `json:"awgJunkMin"`
	AWGJunkMax       int    `json:"awgJunkMax"`
	AWGI1            string `json:"awgI1"`
	AWGAutoI1        bool   `json:"awgAutoI1"`
	AWGGenI1         string `json:"awgGenI1"`
	MasqueSNI        string `json:"masqueSni"`
	MasqueAttempts   int    `json:"masqueAttempts"`
	MTU              int    `json:"mtu"`
	DNS              string `json:"dns"`
}

// Normalize fills defaults and clamps values to the ranges the CLI accepts.
func (o ScanOptions) Normalize() ScanOptions {
	if !validProtocols[o.Protocol] {
		o.Protocol = DefaultProtocol
	}
	if !validBestBy[o.BestBy] {
		o.BestBy = "ping"
	}
	if o.SweepPorts != "" && !validSweepModes[o.SweepPorts] {
		o.SweepPorts = ""
	}
	if !validInner[o.InnerProtocol] {
		o.InnerProtocol = "wg"
	}
	if !validGenI1[o.AWGGenI1] {
		o.AWGGenI1 = "quic"
	}
	clamp := func(v, lo, hi int) int {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	o.Port = clamp(o.Port, 0, 65535)
	o.TimeoutSec = clamp(o.TimeoutSec, 1, 60)
	if o.TimeoutSec == 0 {
		o.TimeoutSec = 2
	}
	o.Jobs = clamp(o.Jobs, 1, 64)
	if o.Jobs == 0 {
		o.Jobs = 10
	}
	o.SamplePerSubnet = clamp(o.SamplePerSubnet, 0, 256)
	o.TunnelPingCount = clamp(o.TunnelPingCount, 0, 64)
	o.AWGJunkCount = clamp(o.AWGJunkCount, 0, 128)
	o.AWGJunkMin = clamp(o.AWGJunkMin, 0, 1280)
	o.AWGJunkMax = clamp(o.AWGJunkMax, 0, 1280)
	o.MasqueAttempts = clamp(o.MasqueAttempts, 1, 10)
	if o.MasqueAttempts == 0 {
		o.MasqueAttempts = 3
	}
	o.MTU = clamp(o.MTU, 0, 65535)
	if o.SamplePerSubnet == 0 && !o.Full {
		o.SamplePerSubnet = 5
	}
	return o
}

// Endpoint - one warpscout result entry.
type Endpoint struct {
	Endpoint    string   `json:"endpoint"`
	IP          string   `json:"ip"`
	Port        int      `json:"port"`
	SeenAs      *string  `json:"seen_as"`
	Node        *string  `json:"node"`
	NodeCity    *string  `json:"node_city"`
	NodeCountry *string  `json:"node_country"`
	PingMS      *float64 `json:"ping_ms"`
	TunPingMS   *float64 `json:"tun_ping_ms"`
	LossPct     *float64 `json:"loss_pct"`
	SpeedMbps   *float64 `json:"speed_mbps"`
	Measured    bool     `json:"measured"`
	Torn        bool     `json:"torn"`
}

// SNIResult - result of one MASQUE H2 SNI scan attempt.
type SNIResult struct {
	SNI        string   `json:"sni"`
	Working    int      `json:"working"`
	Total      int      `json:"total"`
	Best       string   `json:"best"`
	BestIP     string   `json:"best_ip"`
	BestPort   string   `json:"best_port"`
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
	SeenAs     *string  `json:"seen_as,omitempty"`
	Node       *string  `json:"node,omitempty"`
	NodeCity   *string  `json:"node_city,omitempty"`
	PingMS     *float64 `json:"ping_ms,omitempty"`
	TunPingMS  *float64 `json:"tun_ping_ms,omitempty"`
	LossPct    *float64 `json:"loss_pct,omitempty"`
	SpeedMbps  *float64 `json:"speed_mbps,omitempty"`
}

// Status - snapshot of the manager for the UI.
type Status struct {
	State        string      `json:"state"`
	Mode         string      `json:"mode"`
	Phase        string      `json:"phase"`
	CurrentSNI   string      `json:"current_sni"`
	Done         int         `json:"done"`
	Total        int         `json:"total"`
	Error        string      `json:"error"`
	Best         string      `json:"best"`
	Proto        string      `json:"proto"`
	TotalCount   int         `json:"total_count"`
	WorkingCount int         `json:"working_count"`
	HasResult    bool        `json:"has_result"`
	Endpoints    []Endpoint  `json:"endpoints"`
	Picks        []Endpoint  `json:"picks"`
	Torn         []Endpoint  `json:"torn"`
	SNIResults   []SNIResult `json:"sni_results"`
}

// Manager runs warpscout scans. One manager = one scanner; Start/Stop are
// synchronized, Status is safe to poll from the UI goroutine.
type Manager struct {
	mu     sync.Mutex
	binDir string

	state        string
	mode         string
	phase        string
	currentSNI   string
	done         int
	total        int
	lastErr      string
	best         string
	proto        string
	totalCount   int
	workingCount int
	hasResult    bool
	endpoints    []Endpoint
	picks        []Endpoint
	torn         []Endpoint
	sniResults   []SNIResult
	lastOptions  ScanOptions

	cmd     *exec.Cmd
	running bool
}

// NewManager creates a scanner bound to the launcher's bin directory.
func NewManager(binDir string) *Manager {
	return &Manager{binDir: binDir, state: "idle", lastOptions: ScanOptions{}.Normalize()}
}

func (m *Manager) snapshotLocked() Status {
	cp := func(in []Endpoint) []Endpoint {
		if len(in) == 0 {
			return nil
		}
		out := make([]Endpoint, len(in))
		copy(out, in)
		return out
	}
	snis := make([]SNIResult, len(m.sniResults))
	copy(snis, m.sniResults)
	return Status{
		State: m.state, Mode: m.mode, Phase: m.phase, CurrentSNI: m.currentSNI,
		Done: m.done, Total: m.total, Error: m.lastErr, Best: m.best, Proto: m.proto,
		TotalCount: m.totalCount, WorkingCount: m.workingCount, HasResult: m.hasResult,
		Endpoints: cp(m.endpoints), Picks: cp(m.picks), Torn: cp(m.torn), SNIResults: snis,
	}
}

// Status returns the current scan snapshot.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

// LastOptions returns the options of the last started scan.
func (m *Manager) LastOptions() ScanOptions {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastOptions
}

func (m *Manager) fail(msg string) {
	m.mu.Lock()
	m.state = "error"
	m.lastErr = msg
	m.mu.Unlock()
	debuglog.WarnLog("warpscout: %s", msg)
}

// Start begins a normal endpoint scan.
func (m *Manager) Start(o ScanOptions) Status {
	o = o.Normalize()
	m.mu.Lock()
	if m.running {
		st := m.snapshotLocked()
		m.mu.Unlock()
		return st
	}
	m.running = true
	m.state = "starting"
	m.mode = "scan"
	m.phase = ""
	m.currentSNI = ""
	m.done, m.total = 0, 0
	m.lastErr = ""
	m.best = ""
	m.proto = o.Protocol
	m.totalCount, m.workingCount = 0, 0
	m.hasResult = false
	m.endpoints, m.picks, m.torn, m.sniResults = nil, nil, nil, nil
	m.lastOptions = o
	m.mu.Unlock()
	go m.runScan(o)
	return m.Status()
}

// StartSNI starts a sequential MASQUE H2 scan over the given SNI list.
func (m *Manager) StartSNI(snis []string, o ScanOptions) Status {
	clean := make([]string, 0, len(snis))
	seen := map[string]bool{}
	for _, raw := range snis {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ';' || r == ' ' }) {
			d := strings.TrimSpace(part)
			if d == "" || len(d) > 253 || seen[d] {
				continue
			}
			seen[d] = true
			clean = append(clean, d)
		}
	}
	base := o
	if base.Protocol == "" && base.Jobs == 0 {
		base = m.LastOptions()
	}
	base = base.Normalize()
	base.Protocol = "masque-h2"
	m.mu.Lock()
	if m.running {
		st := m.snapshotLocked()
		m.mu.Unlock()
		return st
	}
	if len(clean) == 0 {
		m.state = "error"
		m.lastErr = "SNI list is empty"
		st := m.snapshotLocked()
		m.mu.Unlock()
		return st
	}
	m.running = true
	m.state = "starting"
	m.mode = "sni"
	m.phase = ""
	m.currentSNI = ""
	m.done, m.total = 0, 0
	m.lastErr = ""
	m.best = ""
	m.proto = "masque-h2"
	m.totalCount, m.workingCount = 0, 0
	m.hasResult = false
	m.endpoints, m.picks, m.torn, m.sniResults = nil, nil, nil, nil
	m.lastOptions = base
	m.mu.Unlock()
	go m.runSNI(clean, base)
	return m.Status()
}

// Stop kills the running CLI. Results collected so far are kept.
func (m *Manager) Stop() Status {
	m.mu.Lock()
	cmd := m.cmd
	if m.state != "done" && m.state != "error" {
		if len(m.endpoints) > 0 || len(m.sniResults) > 0 {
			m.hasResult = true
			m.state = "done"
		} else {
			m.state = "idle"
		}
	}
	m.phase = ""
	m.currentSNI = ""
	st := m.snapshotLocked()
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	return st
}

func (m *Manager) stopped() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state == "idle" || m.state == "stopped" || !m.running
}

// prepare makes sure the binary exists and the account is registered.
func (m *Manager) prepare(ctx context.Context) (bin, acct string, err error) {
	m.mu.Lock()
	m.state = "preparing"
	m.lastErr = ""
	m.mu.Unlock()
	bin, err = EnsureBinary(ctx, m.binDir)
	if err != nil {
		return "", "", err
	}
	acct = AccountPath(m.binDir)
	if st, statErr := os.Stat(acct); statErr == nil && st.Size() > 0 {
		return bin, acct, nil
	}
	m.mu.Lock()
	m.state = "registering"
	m.mu.Unlock()
	regCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(regCtx, bin, "register", "-a", acct)
	platform.PrepareCommand(cmd)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if runErr := cmd.Run(); runErr != nil || fileMissing(acct) {
		tail := out.String()
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		msg := "WarpScout register failed"
		if runErr != nil {
			msg += ": " + runErr.Error()
		}
		if strings.TrimSpace(tail) != "" {
			msg += ": " + strings.TrimSpace(tail)
		}
		return "", "", errors.New(msg)
	}
	return bin, acct, nil
}

func fileMissing(path string) bool {
	st, err := os.Stat(path)
	return err != nil || st.Size() == 0
}

func (m *Manager) runScan(o ScanOptions) {
	defer func() {
		m.mu.Lock()
		m.running = false
		m.cmd = nil
		m.mu.Unlock()
	}()
	bin, acct, err := m.prepare(context.Background())
	if err != nil {
		m.fail(err.Error())
		return
	}
	m.mu.Lock()
	if m.state != "idle" && m.state != "stopped" {
		m.state = "scanning"
		m.phase = ""
		m.lastErr = ""
	}
	m.mu.Unlock()

	args := buildScanArgs(acct, o)
	cmd := exec.Command(bin, args...)
	platform.PrepareCommand(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.fail("WarpScout stdout: " + err.Error())
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		m.fail("WarpScout stderr: " + err.Error())
		return
	}
	m.mu.Lock()
	if m.state == "idle" || m.state == "stopped" {
		m.mu.Unlock()
		return
	}
	m.cmd = cmd
	m.mu.Unlock()
	if err := cmd.Start(); err != nil {
		m.fail("WarpScout start: " + err.Error())
		return
	}
	var errTail bytes.Buffer
	stderrDone := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			if errTail.Len() < 4096 {
				errTail.WriteString(sc.Text())
				errTail.WriteByte('\n')
			}
		}
		close(stderrDone)
	}()
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		if m.stopped() {
			break
		}
		m.handleLine(sc.Text())
	}
	rcErr := cmd.Wait()
	<-stderrDone
	m.mu.Lock()
	if m.cmd == cmd {
		m.cmd = nil
	}
	state := m.state
	m.mu.Unlock()
	if state == "done" || state == "error" || state == "idle" || state == "stopped" {
		return
	}
	if rcErr != nil {
		tail := strings.TrimSpace(errTail.String())
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		msg := "WarpScout exited: " + rcErr.Error()
		if tail != "" {
			msg += ": " + tail
		}
		m.fail(msg)
		return
	}
	m.mu.Lock()
	if m.state != "error" && m.state != "idle" && m.state != "stopped" {
		m.state = "done"
	}
	m.mu.Unlock()
}

type streamEvent struct {
	Event    string          `json:"event"`
	Phase    string          `json:"phase"`
	Done     int             `json:"done"`
	Total    int             `json:"total"`
	Endpoint *Endpoint       `json:"endpoint"`
	Result   *streamResult   `json:"result"`
	Error    string          `json:"error"`
}

type streamResult struct {
	Proto        string     `json:"proto"`
	Total        int        `json:"total"`
	WorkingCount int        `json:"working_count"`
	Best         string     `json:"best"`
	Picks        []Endpoint `json:"picks"`
	Working      []Endpoint `json:"working"`
	Torn         []Endpoint `json:"torn"`
}

func (m *Manager) handleLine(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || trimmed[0] != '{' {
		return
	}
	var e streamEvent
	if err := json.Unmarshal([]byte(trimmed), &e); err != nil {
		return
	}
	switch e.Event {
	case "progress":
		m.mu.Lock()
		m.phase = e.Phase
		m.done = e.Done
		m.total = e.Total
		m.mu.Unlock()
	case "endpoint":
		if e.Endpoint == nil || e.Endpoint.Endpoint == "" {
			return
		}
		m.mu.Lock()
		m.addEndpointLocked(*e.Endpoint)
		m.mu.Unlock()
	case "done":
		if e.Result == nil {
			return
		}
		m.mu.Lock()
		if e.Result.Proto != "" {
			m.proto = e.Result.Proto
		}
		m.totalCount = e.Result.Total
		m.workingCount = e.Result.WorkingCount
		m.best = e.Result.Best
		m.endpoints = append([]Endpoint(nil), e.Result.Working...)
		m.picks = append([]Endpoint(nil), e.Result.Picks...)
		m.torn = append([]Endpoint(nil), e.Result.Torn...)
		m.hasResult = true
		m.done = m.total
		m.state = "done"
		m.mu.Unlock()
	case "error":
		m.mu.Lock()
		m.lastErr = e.Error
		m.mu.Unlock()
	}
}

func (m *Manager) addEndpointLocked(ep Endpoint) {
	for i := range m.endpoints {
		if m.endpoints[i].Endpoint == ep.Endpoint {
			m.endpoints[i] = ep
			return
		}
	}
	m.endpoints = append(m.endpoints, ep)
}

func (m *Manager) runSNI(snis []string, o ScanOptions) {
	defer func() {
		m.mu.Lock()
		m.running = false
		m.cmd = nil
		m.mu.Unlock()
	}()
	bin, acct, err := m.prepare(context.Background())
	if err != nil {
		m.fail(err.Error())
		return
	}
	collected := make([]SNIResult, 0, len(snis))
	for idx, sni := range snis {
		if m.stopped() {
			return
		}
		m.mu.Lock()
		m.state = "scanning"
		m.phase = fmt.Sprintf("SNI %d/%d", idx+1, len(snis))
		m.currentSNI = sni
		m.done, m.total = 0, 0
		m.mu.Unlock()

		args := []string{
			"scan", "-a", acct, "-p", "masque-h2",
			"-masque-sni", sni,
			"-masque-attempts", strconv.Itoa(o.MasqueAttempts),
			"-tunnel-jobs", strconv.Itoa(o.Jobs),
			"-no-report", "-stream-json",
		}
		cmd := exec.Command(bin, args...)
		platform.PrepareCommand(cmd)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			collected = append(collected, SNIResult{SNI: sni, Error: err.Error()})
			continue
		}
		stderr, _ := cmd.StderrPipe()
		m.mu.Lock()
		m.cmd = cmd
		m.mu.Unlock()
		if err := cmd.Start(); err != nil {
			collected = append(collected, SNIResult{SNI: sni, Error: err.Error()})
			continue
		}
		var errTail bytes.Buffer
		stderrDone := make(chan struct{})
		go func() {
			if stderr != nil {
				sc := bufio.NewScanner(stderr)
				for sc.Scan() {
					if errTail.Len() < 2048 {
						errTail.WriteString(sc.Text())
						errTail.WriteByte('\n')
					}
				}
			}
			close(stderrDone)
		}()
		var gotDone bool
		var res *streamResult
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for sc.Scan() {
			if m.stopped() {
				break
			}
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] != '{' {
				continue
			}
			var e streamEvent
			if json.Unmarshal([]byte(line), &e) != nil {
				continue
			}
			switch e.Event {
			case "progress":
				m.mu.Lock()
				m.done, m.total = e.Done, e.Total
				m.mu.Unlock()
			case "done":
				if e.Result != nil {
					gotDone = true
					res = e.Result
				}
			}
		}
		waitErr := cmd.Wait()
		<-stderrDone
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
		}
		m.mu.Unlock()
		if m.stopped() {
			return
		}
		if gotDone && res != nil {
			r := SNIResult{SNI: sni, Working: res.WorkingCount, Total: res.Total, Best: res.Best, OK: res.WorkingCount > 0}
			bestIP, bestPort := splitEndpoint(res.Best)
			r.BestIP, r.BestPort = bestIP, bestPort
			var chosen *Endpoint
			for i := range res.Working {
				if res.Working[i].Endpoint == res.Best {
					chosen = &res.Working[i]
					break
				}
			}
			if chosen == nil && len(res.Working) > 0 {
				chosen = &res.Working[0]
				if bestIP == "" {
					bestIP, bestPort = splitEndpoint(chosen.Endpoint)
					r.BestIP, r.BestPort = bestIP, bestPort
				}
			}
			if chosen != nil {
				copyEndpointDetails(chosen, &r)
			}
			collected = append(collected, r)
		} else {
			r := SNIResult{SNI: sni}
			if waitErr != nil {
				tail := strings.TrimSpace(errTail.String())
				if len(tail) > 300 {
					tail = tail[len(tail)-300:]
				}
				r.Error = "exit: " + waitErr.Error()
				if tail != "" {
					r.Error += ": " + tail
				}
			} else {
				r.Error = "no result"
			}
			collected = append(collected, r)
		}
	}
	sort.SliceStable(collected, func(i, j int) bool {
		if collected[i].Working != collected[j].Working {
			return collected[i].Working > collected[j].Working
		}
		return collected[i].Total > collected[j].Total
	})
	m.mu.Lock()
	m.sniResults = collected
	m.proto = "masque-h2"
	m.hasResult = len(collected) > 0
	for _, r := range collected {
		if r.Working > 0 {
			m.best = r.Best
			m.workingCount = r.Working
			m.totalCount = r.Total
			break
		}
	}
	m.phase = ""
	m.currentSNI = ""
	if m.state != "idle" && m.state != "stopped" {
		m.state = "done"
	}
	m.mu.Unlock()
}

func copyEndpointDetails(src *Endpoint, dst *SNIResult) {
	dst.Endpoint = src.Endpoint
	dst.SeenAs = src.SeenAs
	dst.Node = src.Node
	dst.NodeCity = src.NodeCity
	dst.PingMS = src.PingMS
	dst.TunPingMS = src.TunPingMS
	dst.LossPct = src.LossPct
	dst.SpeedMbps = src.SpeedMbps
}

func splitEndpoint(ep string) (host, port string) {
	idx := strings.LastIndex(ep, ":")
	if idx <= 0 || idx == len(ep)-1 {
		return ep, ""
	}
	return strings.Trim(ep[:idx], "[]"), ep[idx+1:]
}

func appendCSV(args []string, flag, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return args
	}
	return append(args, flag, value)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// buildScanArgs builds the CLI arguments for a normal endpoint scan.
func buildScanArgs(acct string, o ScanOptions) []string {
	args := []string{"scan", "-a", acct, "-p", o.Protocol, "-no-report"}
	if o.IPv6 {
		args = append(args, "-6")
	}
	if o.Port > 0 && o.SweepPorts == "" {
		args = append(args, "-port", strconv.Itoa(o.Port))
	}
	if o.TimeoutSec > 0 {
		args = append(args, "-timeout", strconv.Itoa(o.TimeoutSec))
	}
	if o.Jobs > 0 {
		args = append(args, "-tunnel-jobs", strconv.Itoa(o.Jobs))
	}
	if o.Full {
		args = append(args, "-full")
	} else if o.SamplePerSubnet > 0 {
		args = append(args, "-sample", strconv.Itoa(o.SamplePerSubnet))
	}
	args = appendCSV(args, "-target", o.CustomTarget)
	if o.SweepPorts != "" {
		args = append(args, "-sweep-ports", o.SweepPorts)
	}
	if strings.TrimSpace(o.ThroughEndpoint) != "" {
		args = append(args, "-through", strings.TrimSpace(o.ThroughEndpoint), "-inner-proto", o.InnerProtocol)
	}
	pings := o.TunnelPingCount
	if strings.TrimSpace(o.PingTarget) != "" && pings <= 0 {
		pings = 10
	}
	if pings > 0 {
		args = append(args, "-P", "-tun-ping-count", strconv.Itoa(maxInt(pings, 3)))
	}
	args = appendCSV(args, "-ping-target", o.PingTarget)
	if o.SpeedTest || o.BestBy == "speed" {
		args = append(args, "-speed")
	}
	if o.BestBy == "speed" {
		args = append(args, "-best-by", "speed")
	}
	args = appendCSV(args, "-node", o.IncludeNodes)
	args = appendCSV(args, "-exclude-node", o.ExcludeNodes)
	args = appendCSV(args, "-country", o.IncludeCountries)
	args = appendCSV(args, "-exclude-country", o.ExcludeCountries)
	if o.Protocol == "awg" || o.Protocol == "awg31" {
		if o.AWGJunkCount > 0 {
			args = append(args, "-jc", strconv.Itoa(o.AWGJunkCount))
		}
		if o.AWGJunkMin > 0 {
			args = append(args, "-jmin", strconv.Itoa(o.AWGJunkMin))
		}
		if o.AWGJunkMax > 0 {
			args = append(args, "-jmax", strconv.Itoa(o.AWGJunkMax))
		}
		if o.AWGAutoI1 {
			args = append(args, "-gen-i1", o.AWGGenI1)
		} else if strings.TrimSpace(o.AWGI1) != "" {
			args = append(args, "-i1", strings.TrimSpace(o.AWGI1))
		}
	}
	if o.Protocol == "masque" || o.Protocol == "masque-h2" {
		args = appendCSV(args, "-masque-sni", o.MasqueSNI)
		if o.MasqueAttempts > 0 {
			args = append(args, "-masque-attempts", strconv.Itoa(o.MasqueAttempts))
		}
	}
	return append(args, "-stream-json")
}

type accountFile struct {
	ID            string             `json:"id"`
	Token         string             `json:"token"`
	PrivateKey    string             `json:"private_key"`
	PeerPublicKey string             `json:"peer_public_key"`
	IPv4          string             `json:"ipv4"`
	IPv6          string             `json:"ipv6"`
	Masque        *masqueAccountFile `json:"masque"`
}

type masqueAccountFile struct {
	ID            string `json:"id"`
	Token         string `json:"token"`
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6"`
}

func (m *Manager) readAccount() (*accountFile, error) {
	raw, err := os.ReadFile(AccountPath(m.binDir))
	if err != nil {
		return nil, fmt.Errorf("WarpScout account is not registered yet: %w", err)
	}
	var a accountFile
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("WarpScout account is malformed: %w", err)
	}
	return &a, nil
}

func pemToBase64(pem string) string {
	s := strings.NewReplacer(
		"-----BEGIN PUBLIC KEY-----", "",
		"-----END PUBLIC KEY-----", "",
		"\r", "", "\n", "", "\t", "", " ", "",
	).Replace(pem)
	return strings.TrimSpace(s)
}

func withFragment(raw, tag string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = tag
	return u.String()
}

// BuildURI turns an endpoint into a masque:// or wireguard:// share URI for
// input into the launcher's server parser. snis overrides the MASQUE SNI (used
// by SNI scan results). Only masque/masque-h2 and wg are produced here; AWG
// needs the CLI config (AddText) because the generated I1 is not known here.
func (m *Manager) BuildURI(ep Endpoint, protocol, sni string, o ScanOptions) (string, error) {
	host, portStr := ep.IP, strconv.Itoa(ep.Port)
	if host == "" || portStr == "0" {
		host, portStr = splitEndpoint(ep.Endpoint)
	}
	if host == "" || portStr == "" || portStr == "0" {
		return "", fmt.Errorf("endpoint is empty or malformed: %q", ep.Endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("port is invalid: %q", portStr)
	}
	acc, err := m.readAccount()
	if err != nil {
		return "", err
	}
	if protocol == "masque" || protocol == "masque-h2" {
		if acc.Masque == nil {
			return "", fmt.Errorf("WarpScout account has no MASQUE device")
		}
		sni = strings.TrimSpace(sni)
		if sni == "" {
			sni = strings.TrimSpace(o.MasqueSNI)
		}
		if sni == "" {
			sni = DefaultMasqueSNI
		}
		vhttp := "h3"
		if protocol == "masque-h2" {
			vhttp = "h2"
		}
		ma := &warp.MasqueAccount{
			PrivateKeyDER: strings.TrimSpace(acc.Masque.PrivateKey),
			ServerPubDER:  pemToBase64(acc.Masque.PeerPublicKey),
			ClientV4:      strings.TrimSpace(acc.Masque.IPv4),
			ClientV6:      strings.TrimSpace(acc.Masque.IPv6),
			Server:        host,
			Port:          port,
			VHTTP:         vhttp,
			SNI:           sni,
		}
		if strings.TrimSpace(ma.PrivateKeyDER) == "" || ma.ServerPubDER == "" || strings.TrimSpace(ma.ClientV4) == "" {
			return "", fmt.Errorf("WarpScout account has incomplete MASQUE credentials")
		}
		if o.MTU > 0 {
			// no field on warp.MasqueAccount for custom MTU; default MTU is used
			_ = o.MTU
		}
		uri, err := ma.ToMasqueURI()
		if err != nil {
			return "", err
		}
		return withFragment(uri, "WarpScout "+sni), nil
	}
	if protocol == "wg" || protocol == "" {
		a := &warp.Account{
			PrivateKey: strings.TrimSpace(acc.PrivateKey),
			PeerPublic: strings.TrimSpace(acc.PeerPublicKey),
			ClientV4:   strings.TrimSpace(acc.IPv4),
			ClientV6:   strings.TrimSpace(acc.IPv6),
			Endpoint:   joinHostPort(host, port),
		}
		uri, err := a.ToWireguardURI()
		if err != nil {
			return "", err
		}
		return withFragment(uri, "WarpScout "+ep.Endpoint), nil
	}
	return "", fmt.Errorf("protocol %s needs the CLI config", protocol)
}

func joinHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// AddText returns the text to feed into the launcher's AddServers: a share URI
// for MASQUE/WireGuard, or a generated WG/AWG INI config for AWG protocols
// (with a plain WireGuard URI fallback when the CLI config fails).
func (m *Manager) AddText(ep Endpoint, protocol, sni string, o ScanOptions) (string, error) {
	o = o.Normalize()
	if protocol == "" {
		protocol = o.Protocol
	}
	if protocol != "awg" && protocol != "awg31" {
		return m.BuildURI(ep, protocol, sni, o)
	}
	text, err := m.buildINI(ep, protocol, o)
	if err == nil && text != "" {
		return text, nil
	}
	debuglog.WarnLog("warpscout: CLI config for %s failed (%v), falling back to plain WireGuard URI", ep.Endpoint, err)
	return m.BuildURI(ep, "wg", "", o)
}

func (m *Manager) buildINI(ep Endpoint, protocol string, o ScanOptions) (string, error) {
	bin := BinaryPath(m.binDir)
	if _, err := os.Stat(bin); err != nil {
		return "", fmt.Errorf("WarpScout binary is not installed: %w", err)
	}
	acct := AccountPath(m.binDir)
	if fileMissing(acct) {
		return "", fmt.Errorf("WarpScout account is not registered yet")
	}
	host, portStr := ep.IP, strconv.Itoa(ep.Port)
	if host == "" || portStr == "0" {
		host, portStr = splitEndpoint(ep.Endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", fmt.Errorf("port is invalid: %q", portStr)
	}
	args := []string{
		"scan", "-a", acct, "-p", protocol,
		"-target", host, "-port", strconv.Itoa(port),
		"-conf", "-", "-no-report",
	}
	if o.TimeoutSec > 0 {
		args = append(args, "-timeout", strconv.Itoa(o.TimeoutSec))
	}
	if o.Jobs > 0 {
		args = append(args, "-tunnel-jobs", strconv.Itoa(o.Jobs))
	}
	if o.MTU > 0 {
		args = append(args, "-mtu", strconv.Itoa(o.MTU))
	}
	if strings.TrimSpace(o.DNS) != "" {
		args = append(args, "-dns", strings.TrimSpace(o.DNS))
	}
	if o.AWGJunkCount > 0 {
		args = append(args, "-jc", strconv.Itoa(o.AWGJunkCount))
	}
	if o.AWGJunkMin > 0 {
		args = append(args, "-jmin", strconv.Itoa(o.AWGJunkMin))
	}
	if o.AWGJunkMax > 0 {
		args = append(args, "-jmax", strconv.Itoa(o.AWGJunkMax))
	}
	if o.AWGAutoI1 {
		args = append(args, "-gen-i1", o.AWGGenI1)
	} else if strings.TrimSpace(o.AWGI1) != "" {
		args = append(args, "-i1", strings.TrimSpace(o.AWGI1))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	platform.PrepareCommand(cmd)
	var out bytes.Buffer
	var errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err = cmd.Run()
	cfg := out.String()
	if err == nil && strings.Contains(cfg, "[Interface]") && strings.Contains(cfg, "[Peer]") {
		return cfg, nil
	}
	if err == nil {
		err = errors.New("no config in output")
	}
	tail := strings.TrimSpace(errBuf.String())
	if len(tail) > 400 {
		tail = tail[len(tail)-400:]
	}
	if tail != "" {
		return "", fmt.Errorf("%w: %s", err, tail)
	}
	return "", err
}

// SNIForEndpoint returns the SNI stored on an SNI scan result.
func SNIForEndpoint(r SNIResult) string {
	return strings.TrimSpace(r.SNI)
}

// EndpointFromSNI builds an Endpoint for a working SNI result.
func EndpointFromSNI(r SNIResult) Endpoint {
	port, _ := strconv.Atoi(r.BestPort)
	tag := r.Endpoint
	if tag == "" {
		tag = r.Best
	}
	return Endpoint{
		Endpoint: tag, IP: r.BestIP, Port: port,
		SeenAs: r.SeenAs, Node: r.Node, NodeCity: r.NodeCity,
		PingMS: r.PingMS, TunPingMS: r.TunPingMS, LossPct: r.LossPct, SpeedMbps: r.SpeedMbps,
	}
}

// EnsureConfigDir is a small helper for callers that only have a binDir.
func EnsureConfigDir(binDir string) error {
	if err := os.MkdirAll(binDir, platform.DefaultDirMode); err != nil {
		return err
	}
	_, err := os.Stat(filepath.Join(binDir, "wizard_template.json"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
