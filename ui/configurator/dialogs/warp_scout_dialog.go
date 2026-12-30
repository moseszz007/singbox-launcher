package dialogs

// warp_scout_dialog.go - WarpScout window: runs the vernette/warpscout CLI
// (scan / MASQUE H2 SNI scan), shows progress and results, and adds working
// endpoints to the servers list as masque:// / wireguard:// URIs or WG/AWG INI.

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"singbox-launcher/core/warpscout"
	"singbox-launcher/internal/locale"
)

const warpScoutSniDefaults = `gosuslugi.ru
www.sberbank.ru
www.ozon.ru
www.wildberries.ru
www.avito.ru
ya.ru
vk.com
mail.ru
www.rzd.ru
lkfl2.nalog.ru
www.mos.ru
www.mts.ru
www.beeline.ru
www.megafon.ru
www.rt.ru
dzen.ru`

type warpScoutForm struct {
	protocol *widget.Select
	target   *widget.Entry

	port       *widget.Entry
	timeout    *widget.Entry
	jobs       *widget.Entry
	sample     *widget.Entry
	tunPings   *widget.Entry
	pingTarget *widget.Entry

	ipv6      *widget.Check
	full      *widget.Check
	speedTest *widget.Check
	bestBy    *widget.Select

	innerProto *widget.Select
	sweepPorts *widget.Select
	through    *widget.Entry

	includeNodes     *widget.Entry
	excludeNodes     *widget.Entry
	includeCountries *widget.Entry
	excludeCountries *widget.Entry

	awgJc    *widget.Entry
	awgJmin  *widget.Entry
	awgJmax  *widget.Entry
	awgI1    *widget.Entry
	awgAuto  *widget.Check
	awgGenI1 *widget.Select

	masqueSni      *widget.Entry
	masqueAttempts *widget.Entry
	mtu            *widget.Entry
	dns            *widget.Entry

	sniList *widget.Entry
	autoAdd *widget.Check
}

func newWarpScoutForm() *warpScoutForm {
	entry := func(text string) *widget.Entry {
		e := widget.NewEntry()
		e.SetText(text)
		return e
	}
	f := &warpScoutForm{
		protocol: widget.NewSelect([]string{"awg31", "awg", "wg", "masque", "masque-h2"}, nil),
		target:   entry(""),
		port:     entry(""),
		timeout:  entry("2"),
		jobs:     entry("10"),
		sample:   entry("5"),
		tunPings: entry("10"),

		pingTarget: entry(""),
		ipv6:       widget.NewCheck(locale.T("IPv6"), nil),
		full:       widget.NewCheck(locale.T("Full scan"), nil),
		speedTest:  widget.NewCheck(locale.T("Speed test"), nil),
		bestBy:     widget.NewSelect([]string{"ping", "speed"}, nil),
		innerProto: widget.NewSelect([]string{"wg", "awg", "awg31"}, nil),
		sweepPorts: widget.NewSelect([]string{"none", "open", "all"}, nil),
		through:    entry(""),

		includeNodes:     entry(""),
		excludeNodes:     entry(""),
		includeCountries: entry(""),
		excludeCountries: entry(""),

		awgJc:    entry(""),
		awgJmin:  entry(""),
		awgJmax:  entry(""),
		awgI1:    entry(""),
		awgAuto:  widget.NewCheck(locale.T("Auto I1"), nil),
		awgGenI1: widget.NewSelect([]string{"quic", "dns", "sip", "stun", "random"}, nil),

		masqueSni:      entry(""),
		masqueAttempts: entry("3"),
		mtu:            entry(""),
		dns:            entry(""),

		sniList: widget.NewMultiLineEntry(),
		autoAdd: widget.NewCheck(locale.T("Auto-add working SNI"), nil),
	}
	f.protocol.SetSelected("awg31")
	f.bestBy.SetSelected("ping")
	f.innerProto.SetSelected("wg")
	f.sweepPorts.SetSelected("none")
	f.awgGenI1.SetSelected("quic")
	f.sniList.SetText(warpScoutSniDefaults)
	f.sniList.Wrapping = fyne.TextWrapOff
	f.sniList.SetMinRowsVisible(5)
	return f
}

func wsAtoi(e *widget.Entry, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(e.Text))
	if err != nil {
		return def
	}
	return v
}

func (f *warpScoutForm) options() warpscout.ScanOptions {
	sweep := f.sweepPorts.Selected
	if sweep == "none" {
		sweep = ""
	}
	return warpscout.ScanOptions{
		Protocol:         f.protocol.Selected,
		IPv6:             f.ipv6.Checked,
		Port:             wsAtoi(f.port, 0),
		TimeoutSec:       wsAtoi(f.timeout, 2),
		Jobs:             wsAtoi(f.jobs, 10),
		SamplePerSubnet:  wsAtoi(f.sample, 5),
		Full:             f.full.Checked,
		CustomTarget:     strings.TrimSpace(f.target.Text),
		TunnelPingCount:  wsAtoi(f.tunPings, 0),
		PingTarget:       strings.TrimSpace(f.pingTarget.Text),
		SpeedTest:        f.speedTest.Checked,
		BestBy:           f.bestBy.Selected,
		SweepPorts:       sweep,
		ThroughEndpoint:  strings.TrimSpace(f.through.Text),
		InnerProtocol:    f.innerProto.Selected,
		IncludeNodes:     strings.TrimSpace(f.includeNodes.Text),
		ExcludeNodes:     strings.TrimSpace(f.excludeNodes.Text),
		IncludeCountries: strings.TrimSpace(f.includeCountries.Text),
		ExcludeCountries: strings.TrimSpace(f.excludeCountries.Text),
		AWGJunkCount:     wsAtoi(f.awgJc, 0),
		AWGJunkMin:       wsAtoi(f.awgJmin, 0),
		AWGJunkMax:       wsAtoi(f.awgJmax, 0),
		AWGI1:            strings.TrimSpace(f.awgI1.Text),
		AWGAutoI1:        f.awgAuto.Checked,
		AWGGenI1:         f.awgGenI1.Selected,
		MasqueSNI:        strings.TrimSpace(f.masqueSni.Text),
		MasqueAttempts:   wsAtoi(f.masqueAttempts, 3),
		MTU:              wsAtoi(f.mtu, 0),
		DNS:              strings.TrimSpace(f.dns.Text),
	}.Normalize()
}

func wsRow(label string, obj fyne.CanvasObject) fyne.CanvasObject {
	lbl := widget.NewLabel(label)
	lbl.Wrapping = fyne.TextWrapOff
	return container.NewBorder(nil, nil, container.NewGridWrap(fyne.NewSize(190, 34), lbl), nil, obj)
}

func wsSummary(ep warpscout.Endpoint) string {
	parts := []string{ep.Endpoint}
	if ep.Node != nil && *ep.Node != "" {
		parts = append(parts, "node "+*ep.Node)
	}
	if ep.SeenAs != nil && *ep.SeenAs != "" {
		parts = append(parts, "seen "+*ep.SeenAs)
	}
	if ep.PingMS != nil {
		parts = append(parts, fmt.Sprintf("%.0f ms", *ep.PingMS))
	}
	if ep.SpeedMbps != nil {
		parts = append(parts, fmt.Sprintf("%.1f Mbps", *ep.SpeedMbps))
	}
	if ep.Torn {
		parts = append(parts, "torn")
	}
	return strings.Join(parts, " | ")
}

// ShowWarpScoutDialog opens the WarpScout window. addServers appends URIs/INI
// text to the servers list (WARP folder) and returns an error on failure.
func ShowWarpScoutDialog(binDir string, addServers func(folderID string, uris []string) (string, error)) {
	win := fyne.CurrentApp().NewWindow(locale.T("WarpScout"))
	win.Resize(fyne.NewSize(940, 820))

	m := warpscout.NewManager(binDir)
	form := newWarpScoutForm()

	statusLabel := widget.NewLabel(locale.T("Idle"))
	statusLabel.Wrapping = fyne.TextWrapWord
	noteLabel := widget.NewLabel("")
	noteLabel.Wrapping = fyne.TextWrapWord

	protocolSel := form.protocol
	targetEntry := form.target

	// Keep the rarely used fields compact but visible in one scrollable form.
	formBox := container.NewVBox(
		wsRow(locale.T("Protocol"), protocolSel),
		wsRow(locale.T("Target (IP/CIDR, empty = auto)"), targetEntry),
		container.NewGridWithColumns(2,
			wsRow(locale.T("Port (empty = auto)"), form.port),
			wsRow(locale.T("Timeout, s"), form.timeout),
			wsRow(locale.T("Jobs"), form.jobs),
			wsRow(locale.T("Sample per subnet"), form.sample),
			wsRow(locale.T("Tunnel pings"), form.tunPings),
			wsRow(locale.T("Ping target"), form.pingTarget),
		),
		container.NewGridWithColumns(4, form.ipv6, form.full, form.speedTest, form.autoAdd),
		container.NewGridWithColumns(2,
			wsRow(locale.T("Best by"), form.bestBy),
			wsRow(locale.T("Inner protocol"), form.innerProto),
			wsRow(locale.T("Sweep ports"), form.sweepPorts),
			wsRow(locale.T("Through endpoint"), form.through),
			wsRow(locale.T("Include nodes"), form.includeNodes),
			wsRow(locale.T("Exclude nodes"), form.excludeNodes),
			wsRow(locale.T("Include countries"), form.includeCountries),
			wsRow(locale.T("Exclude countries"), form.excludeCountries),
		),
		container.NewGridWithColumns(2,
			wsRow(locale.T("Junk count (jc)"), form.awgJc),
			wsRow(locale.T("Junk min"), form.awgJmin),
			wsRow(locale.T("Junk max"), form.awgJmax),
			wsRow(locale.T("Junk I1"), form.awgI1),
			wsRow(locale.T("Gen I1"), form.awgGenI1),
			wsRow(locale.T("MASQUE SNI"), form.masqueSni),
			wsRow(locale.T("MASQUE attempts"), form.masqueAttempts),
			wsRow(locale.T("MTU"), form.mtu),
			wsRow(locale.T("DNS"), form.dns),
		),
		container.NewHBox(form.awgAuto),
		wsRow(locale.T("SNI list"), form.sniList),
	)

	resultsBox := container.NewVBox()
	resultsScroll := container.NewVScroll(resultsBox)
	resultsScroll.SetMinSize(fyne.NewSize(880, 280))

	startBtn := widget.NewButtonWithIcon(locale.T("Scan"), theme.MediaPlayIcon(), nil)
	sniBtn := widget.NewButtonWithIcon(locale.T("Scan SNI"), theme.MediaPlayIcon(), nil)
	stopBtn := widget.NewButtonWithIcon(locale.T("Stop"), theme.MediaStopIcon(), nil)
	addSniBtn := widget.NewButtonWithIcon(locale.T("Add working SNI"), theme.ContentAddIcon(), nil)
	closeBtn := widget.NewButton(locale.T("Close"), func() { win.Close() })

	startBtn.Importance = widget.HighImportance
	sniBtn.Importance = widget.HighImportance

	// addTexts feeds generated URIs/INI text into the servers list on the UI thread.
	addTexts := func(texts []string) {
		if len(texts) == 0 || addServers == nil {
			return
		}
		_, err := addServers("", texts)
		if err != nil {
			dialog.ShowError(err, win)
			noteLabel.SetText(err.Error())
			return
		}
		noteLabel.SetText(locale.T("Added to servers. Save the configuration to use them."))
	}

	// addOne builds the config text in the background and adds a single endpoint.
	addOne := func(ep warpscout.Endpoint, protocol, sni string, o warpscout.ScanOptions) {
		noteLabel.SetText(locale.T("Adding..."))
		go func() {
			text, err := m.AddText(ep, protocol, sni, o)
			fyne.Do(func() {
				if err != nil {
					dialog.ShowError(err, win)
					noteLabel.SetText(err.Error())
					return
				}
				addTexts([]string{text})
			})
		}()
	}

	addWorkingSNIs := func(results []warpscout.SNIResult) {
		opts := m.LastOptions()
		working := make([]warpscout.SNIResult, 0, len(results))
		for _, r := range results {
			if r.OK && r.Working > 0 && r.BestIP != "" && r.BestPort != "" {
				working = append(working, r)
			}
		}
		if len(working) == 0 {
			noteLabel.SetText(locale.T("No working SNI to add"))
			return
		}
		noteLabel.SetText(locale.T("Adding..."))
		go func() {
			texts := make([]string, 0, len(working))
			seen := map[string]bool{}
			for _, r := range working {
				ep := warpscout.EndpointFromSNI(r)
				key := ep.Endpoint + "|" + r.SNI
				if seen[key] {
					continue
				}
				seen[key] = true
				text, err := m.BuildURI(ep, "masque-h2", r.SNI, opts)
				if err != nil {
					continue
				}
				texts = append(texts, text)
			}
			fyne.Do(func() {
				if len(texts) == 0 {
					noteLabel.SetText(locale.T("WarpScout config failed"))
					return
				}
				addTexts(texts)
			})
		}()
	}

	startBtn.OnTapped = func() {
		noteLabel.SetText("")
		m.Start(form.options())
	}
	sniBtn.OnTapped = func() {
		noteLabel.SetText("")
		m.StartSNI([]string{form.sniList.Text}, form.options())
	}
	stopBtn.OnTapped = func() {
		m.Stop()
	}
	addSniBtn.OnTapped = func() {
		addWorkingSNIs(m.Status().SNIResults)
	}

	var lastSig string
	var autoAdding int32
	var closed int32

	update := func(st warpscout.Status) {
		switch st.State {
		case "", "idle":
			statusLabel.SetText(locale.T("Idle"))
		case "preparing":
			statusLabel.SetText(locale.T("Preparing WarpScout..."))
		case "registering":
			statusLabel.SetText(locale.T("Registering WARP account..."))
		case "starting":
			statusLabel.SetText(locale.T("Starting..."))
		case "scanning":
			if st.Mode == "sni" {
				statusLabel.SetText(fmt.Sprintf("%s: %s (%d/%d)", st.Phase, st.CurrentSNI, st.Done, st.Total))
			} else if st.Total > 0 {
				statusLabel.SetText(fmt.Sprintf("%s: %d/%d", locale.T("Scanning"), st.Done, st.Total))
			} else {
				statusLabel.SetText(locale.T("Scanning") + "...")
			}
		case "done":
			statusLabel.SetText(fmt.Sprintf("%s: %d / %d", locale.T("Done"), st.WorkingCount, st.TotalCount))
		case "error":
			statusLabel.SetText(locale.T("Error") + ": " + st.Error)
		default:
			statusLabel.SetText(st.State)
		}
		if st.State == "scanning" || st.State == "done" {
			startBtn.Disable()
			sniBtn.Disable()
		} else {
			startBtn.Enable()
			sniBtn.Enable()
		}
		if st.State == "scanning" || st.State == "preparing" || st.State == "registering" || st.State == "starting" {
			stopBtn.Enable()
		} else {
			stopBtn.Disable()
		}

		sig := fmt.Sprintf("%s|%d|%d|%d|%s|%d", st.State, len(st.Endpoints), len(st.SNIResults), st.WorkingCount, st.Best, st.TotalCount)
		if sig == lastSig {
			return
		}
		lastSig = sig

		resultsBox.Objects = nil
		opts := m.LastOptions()
		if len(st.SNIResults) > 0 {
			resultsBox.Add(widget.NewLabel(locale.T("SNI results")))
			for _, r := range st.SNIResults {
				r := r
				label := fmt.Sprintf("%s — %d/%d", r.SNI, r.Working, r.Total)
				if r.Best != "" {
					label += " | " + r.Best
				}
				if r.Error != "" {
					label += " | " + r.Error
				}
				lbl := widget.NewLabel(label)
				lbl.Truncation = fyne.TextTruncateEllipsis
				if r.OK && r.Working > 0 {
					btn := widget.NewButton(locale.T("Add"), func() {
						ep := warpscout.EndpointFromSNI(r)
						addOne(ep, "masque-h2", r.SNI, opts)
					})
					resultsBox.Add(container.NewBorder(nil, nil, nil, btn, lbl))
				} else {
					resultsBox.Add(lbl)
				}
			}
		}
		if len(st.Endpoints) > 0 {
			resultsBox.Add(widget.NewLabel(fmt.Sprintf("%s: %d / %d", locale.T("Working endpoints"), st.WorkingCount, st.TotalCount)))
			limit := len(st.Endpoints)
			if limit > 300 {
				limit = 300
			}
			for i := 0; i < limit; i++ {
				ep := st.Endpoints[i]
				lbl := widget.NewLabel(wsSummary(ep))
				lbl.Truncation = fyne.TextTruncateEllipsis
				btn := widget.NewButton(locale.T("Add"), func() {
					addOne(ep, opts.Protocol, "", opts)
				})
				resultsBox.Add(container.NewBorder(nil, nil, nil, btn, lbl))
			}
			if len(st.Endpoints) > limit {
				resultsBox.Add(widget.NewLabel(fmt.Sprintf("... %d", len(st.Endpoints)-limit)))
			}
		}
		resultsBox.Refresh()
		resultsScroll.Refresh()

		// Auto-add working SNI results once per distinct result set.
		if form.autoAdd.Checked && st.State == "done" && st.Mode == "sni" && len(st.SNIResults) > 0 {
			if atomic.CompareAndSwapInt32(&autoAdding, 0, 1) {
				addWorkingSNIs(st.SNIResults)
				atomic.StoreInt32(&autoAdding, 0)
			}
		}
	}

	header := container.NewVBox(
		widget.NewLabel(locale.T("WarpScout finds Cloudflare WARP endpoints and SNI that work from this network.")),
		container.NewHBox(startBtn, sniBtn, stopBtn, addSniBtn, layout.NewSpacer(), closeBtn),
		statusLabel,
		noteLabel,
	)
	body := container.NewVBox(
		widget.NewSeparator(),
		formBox,
		widget.NewSeparator(),
		resultsScroll,
	)
	win.SetContent(container.NewBorder(header, nil, nil, nil, container.NewVScroll(body)))
	win.SetCloseIntercept(func() {
		atomic.StoreInt32(&closed, 1)
		m.Stop()
		win.Close()
	})

	go func() {
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		for {
			if atomic.LoadInt32(&closed) == 1 {
				return
			}
			<-t.C
			if atomic.LoadInt32(&closed) == 1 {
				return
			}
			st := m.Status()
			fyne.Do(func() {
				if atomic.LoadInt32(&closed) == 0 {
					update(st)
				}
			})
		}
	}()
	win.Show()
}
