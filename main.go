package main

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"

	"io/ioutil"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"

	"crypto/md5"
	"encoding/hex"
	"encoding/json"

	http2 "golang.org/x/net/http2"
	yaml "gopkg.in/yaml.v3"
)

// RequestSettings holds user-configurable scraping options
type RequestSettings struct {
	URLs                []string
	Proxies             []string
	NumRequests         int
	DelayMin            int
	DelayMax            int
	TLSProfile          string
	RequestType         string
	PostBody            string
	AdvancedClientHello string // for advanced config
}

type AdvancedClientHelloConfig struct {
	Ciphers    []uint16       `json:"ciphers"`
	Curves     []utls.CurveID `json:"curves"`
	Extensions []string       `json:"extensions"` // Only basic support for now
}

type FingerprintProfile struct {
	Name       string            `yaml:"name"`
	Ciphers    []uint16          `yaml:"ciphers"`
	Curves     []utls.CurveID    `yaml:"curves"`
	Extensions []string          `yaml:"extensions"`
	Headers    map[string]string `yaml:"headers"`
}

var fingerprintPool []FingerprintProfile

func loadFingerprintPoolFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var pool []FingerprintProfile
	if err := yaml.Unmarshal(data, &pool); err != nil {
		return err
	}
	fingerprintPool = pool
	return nil
}

func parseSettings(urlEntry, proxyEntry, numRequests, delayMin, delayMax *widget.Entry, tlsSelect, requestType *widget.Select, postBodyEntry *widget.Entry, advancedEntry *widget.Entry) (*RequestSettings, error) {
	urls := []string{}
	for _, u := range splitAndTrim(urlEntry.Text) {
		if u != "" {
			urls = append(urls, u)
		}
	}
	proxies := []string{}
	for _, p := range splitAndTrim(proxyEntry.Text) {
		if p != "" {
			proxies = append(proxies, p)
		}
	}
	nr, err := strconv.Atoi(numRequests.Text)
	if err != nil || nr <= 0 {
		return nil, fmt.Errorf("invalid number of requests")
	}
	dmin, err := strconv.Atoi(delayMin.Text)
	if err != nil || dmin < 0 {
		return nil, fmt.Errorf("invalid min delay")
	}
	dmax, err := strconv.Atoi(delayMax.Text)
	if err != nil || dmax < dmin {
		return nil, fmt.Errorf("invalid max delay")
	}
	return &RequestSettings{
		URLs:                urls,
		Proxies:             proxies,
		NumRequests:         nr,
		DelayMin:            dmin,
		DelayMax:            dmax,
		TLSProfile:          tlsSelect.Selected,
		RequestType:         requestType.Selected,
		PostBody:            postBodyEntry.Text,
		AdvancedClientHello: advancedEntry.Text,
	}, nil
}

func splitAndTrim(s string) []string {
	lines := strings.Split(s, "\n")
	result := []string{}
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func getUTLSConfig(profile string) *utls.ClientHelloID {
	switch profile {
	case "Chrome":
		return &utls.HelloChrome_Auto
	case "Firefox":
		return &utls.HelloFirefox_Auto
	case "Safari":
		return &utls.HelloSafari_Auto
	case "Random":
		ids := []*utls.ClientHelloID{&utls.HelloChrome_Auto, &utls.HelloFirefox_Auto, &utls.HelloSafari_Auto}
		return ids[rand.Intn(len(ids))]
	default:
		return &utls.HelloChrome_Auto
	}
}

// Helper to calculate JA3 string from uTLS ClientHelloSpec
func calcJA3Spec(spec *utls.ClientHelloSpec) string {
	// This is a simplified version for the main fields
	var (
		ver                           string
		ciphers, exts, curves, points []string
	)
	ver = fmt.Sprintf("%d", spec.TLSVersMin)
	for _, c := range spec.CipherSuites {
		ciphers = append(ciphers, fmt.Sprintf("%d", c))
	}
	for _, e := range spec.Extensions {
		extType := fmt.Sprintf("%T", e)
		extType = strings.TrimPrefix(extType, "*utls.")
		exts = append(exts, extType)
		// For supported curves/points, dig deeper
		if sc, ok := e.(*utls.SupportedCurvesExtension); ok {
			for _, v := range sc.Curves {
				curves = append(curves, fmt.Sprintf("%d", v))
			}
		}
		if sp, ok := e.(*utls.SupportedPointsExtension); ok {
			for _, v := range sp.SupportedPoints {
				points = append(points, fmt.Sprintf("%d", v))
			}
		}
	}
	return fmt.Sprintf("%s,%s,%s,%s,%s",
		ver,
		strings.Join(ciphers, "-"),
		strings.Join(exts, "-"),
		strings.Join(curves, "-"),
		strings.Join(points, "-"),
	)
}

func buildHTTPClientWithSpec(proxyStr string, clientHello *utls.ClientHelloID, customSpec *utls.ClientHelloSpec, jar http.CookieJar) (*http.Client, error) {
	var dialer proxy.Dialer = proxy.Direct
	if proxyStr != "" {
		proxyURL, err := url.Parse("http://" + proxyStr)
		if err == nil {
			if proxyURL.Scheme == "socks5" || proxyURL.Port() == "1080" {
				dialer, err = proxy.SOCKS5("tcp", proxyURL.Host, nil, proxy.Direct)
				if err != nil {
					return nil, err
				}
			}
		}
	}

	utlsConfig := &utls.Config{InsecureSkipVerify: false}

	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := dialer.Dial(network, addr)
			if err != nil {
				return nil, err
			}
			var tlsConn *utls.UConn
			if customSpec != nil {
				tlsConn = utls.UClient(rawConn, utlsConfig, utls.HelloCustom)
				err = tlsConn.ApplyPreset(customSpec)
				if err != nil {
					return nil, err
				}
			} else if clientHello != nil {
				tlsConn = utls.UClient(rawConn, utlsConfig, *clientHello)
			} else {
				tlsConn = utls.UClient(rawConn, utlsConfig, utls.HelloChrome_Auto)
			}
			if err := tlsConn.Handshake(); err != nil {
				return nil, err
			}
			return tlsConn, nil
		},
	}
	// Explicitly enable HTTP/2 support
	http2.ConfigureTransport(transport)
	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
		Jar: jar,
	}, nil
}

func buildAdvancedClientHelloSpec(cfgStr string) (*utls.ClientHelloSpec, error) {
	var cfg AdvancedClientHelloConfig
	if err := json.Unmarshal([]byte(cfgStr), &cfg); err != nil {
		return nil, err
	}
	exts := []utls.TLSExtension{}
	for _, ext := range cfg.Extensions {
		switch ext {
		case "sni":
			exts = append(exts, &utls.SNIExtension{})
		case "supported_curves":
			exts = append(exts, &utls.SupportedCurvesExtension{Curves: cfg.Curves})
		case "supported_points":
			exts = append(exts, &utls.SupportedPointsExtension{SupportedPoints: []byte{0}})
		case "alpn":
			exts = append(exts, &utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}})
			// Add more as needed
		}
	}
	return &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS12,
		TLSVersMax:         utls.VersionTLS13,
		CipherSuites:       cfg.Ciphers,
		Extensions:         exts,
		CompressionMethods: []uint8{0},
	}, nil
}

func browserHeaders(profile string) http.Header {
	headers := http.Header{}
	switch profile {
	case "Chrome":
		headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	case "Firefox":
		headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0")
	case "Safari":
		headers.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15")
	default:
		headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	}
	headers.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	headers.Set("Accept-Language", "en-US,en;q=0.9")
	headers.Set("Accept-Encoding", "gzip, deflate, br")
	headers.Set("Connection", "keep-alive")
	headers.Set("Upgrade-Insecure-Requests", "1")
	return headers
}

func detectChallenge(status int, body string) (blocked, challenged bool) {
	if status == 403 || status == 429 {
		return true, false
	}
	markers := []string{"cf-challenge", "g-recaptcha", "verify you are human", "captcha"}
	for _, m := range markers {
		if strings.Contains(strings.ToLower(body), m) {
			return false, true
		}
	}
	return false, false
}

func validateProxies(proxies []string) []string {
	valid := []string{}
	for _, proxy := range proxies {
		jar, _ := cookiejar.New(nil)
		client, err := buildHTTPClientWithSpec(proxy, nil, nil, jar) // Pass nil for clientHello and customSpec
		if err != nil {
			continue
		}
		// Test with a quick GET to Google
		req, err := http.NewRequest("GET", "https://www.google.com", nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == 200 {
			valid = append(valid, proxy)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	return valid
}

func runScraper(ctx context.Context, settings *RequestSettings, logFn func(string)) {
	logFile, err := os.OpenFile("scraper.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		logFn("[ERROR] Could not open log file: " + err.Error())
	}
	defer logFile.Close()
	writeLog := func(msg string) {
		logFn(msg)
		if logFile != nil {
			logFile.WriteString(time.Now().Format("2006-01-02 15:04:05 ") + msg + "\n")
		}
	}
	writeLog("[INFO] Validating proxies...")
	validProxies := validateProxies(settings.Proxies)
	if len(validProxies) == 0 {
		writeLog("[ERROR] No valid proxies found. Aborting.")
		return
	}
	if len(validProxies) < len(settings.Proxies) {
		writeLog(fmt.Sprintf("[WARN] %d/%d proxies are valid. Dead proxies skipped.", len(validProxies), len(settings.Proxies)))
	}
	settings.Proxies = validProxies
	writeLog("[INFO] Starting scraping...")
	jar, _ := cookiejar.New(nil)
	maxRetries := 3
	proxyCount := len(settings.Proxies)
	for i := 0; i < settings.NumRequests; i++ {
		select {
		case <-ctx.Done():
			writeLog("[INFO] Scraping stopped by user.")
			return
		default:
		}
		url := settings.URLs[i%len(settings.URLs)]
		var success bool
		for retry := 0; retry < maxRetries; retry++ {
			select {
			case <-ctx.Done():
				writeLog("[INFO] Scraping stopped by user.")
				return
			default:
			}
			proxyIdx := (i + retry) % proxyCount
			proxy := settings.Proxies[proxyIdx]
			// Randomize TLS fingerprint on retry if Random is selected
			tlsProfile := settings.TLSProfile
			var poolProfile *FingerprintProfile
			if tlsProfile == "Random" && len(fingerprintPool) > 0 {
				idx := rand.Intn(len(fingerprintPool))
				poolProfile = &fingerprintPool[idx]
			}
			var clientHello *utls.ClientHelloID
			var customSpec *utls.ClientHelloSpec
			if poolProfile != nil {
				customSpec = &utls.ClientHelloSpec{
					TLSVersMin:         utls.VersionTLS12,
					TLSVersMax:         utls.VersionTLS13,
					CipherSuites:       poolProfile.Ciphers,
					Extensions:         []utls.TLSExtension{}, // Extensions can be built out as needed
					CompressionMethods: []uint8{0},
				}
				// TODO: Build extensions from poolProfile.Extensions
			} else if tlsProfile == "Advanced" && settings.AdvancedClientHello != "" {
				spec, err := buildAdvancedClientHelloSpec(settings.AdvancedClientHello)
				if err != nil {
					writeLog("[ERROR] Invalid advanced ClientHello config: " + err.Error())
					continue
				}
				customSpec = spec
			} else {
				clientHello = getUTLSConfig(tlsProfile)
			}
			var ja3hash string
			if customSpec != nil {
				ja3str := calcJA3Spec(customSpec)
				h := md5.Sum([]byte(ja3str))
				ja3hash = hex.EncodeToString(h[:])
			} else if clientHello != nil {
				var spec utls.ClientHelloSpec
				switch *clientHello {
				case utls.HelloChrome_Auto:
					s, _ := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
					spec = s
				case utls.HelloFirefox_Auto:
					s, _ := utls.UTLSIdToSpec(utls.HelloFirefox_Auto)
					spec = s
				case utls.HelloSafari_Auto:
					s, _ := utls.UTLSIdToSpec(utls.HelloSafari_Auto)
					spec = s
				}
				ja3str := calcJA3Spec(&spec)
				h := md5.Sum([]byte(ja3str))
				ja3hash = hex.EncodeToString(h[:])
			}
			// Pass customSpec to buildHTTPClient if present
			client, err := buildHTTPClientWithSpec(proxy, clientHello, customSpec, jar)
			if err != nil {
				writeLog(fmt.Sprintf("[ERROR] Proxy/TLS setup failed: %v (proxy: %s) [retry %d/%d] JA3: %s", err, proxy, retry+1, maxRetries, ja3hash))
				continue // Retry with next proxy
			}
			req, err := http.NewRequest(settings.RequestType, url, nil)
			if settings.RequestType == "POST" {
				req, err = http.NewRequest(settings.RequestType, url, strings.NewReader(settings.PostBody))
			}
			if err != nil {
				writeLog(fmt.Sprintf("[ERROR] Request build failed: %v [retry %d/%d] JA3: %s", err, retry+1, maxRetries, ja3hash))
				continue // Retry with next proxy
			}
			headers := browserHeaders(tlsProfile)
			for k, v := range headers {
				for _, vv := range v {
					req.Header.Add(k, vv)
				}
			}
			resp, err := client.Do(req)
			if err != nil {
				writeLog(fmt.Sprintf("[ERROR] Request failed: %v (proxy: %s) [retry %d/%d] JA3: %s", err, proxy, retry+1, maxRetries, ja3hash))
				continue // Retry with next proxy
			}
			bodyBytes, _ := ioutil.ReadAll(resp.Body)
			resp.Body.Close()
			bodyStr := string(bodyBytes)
			blocked, challenged := detectChallenge(resp.StatusCode, bodyStr)
			if blocked {
				writeLog(fmt.Sprintf("[BLOCKED] %s via %s (status: %d) [retry %d/%d] JA3: %s", url, proxy, resp.StatusCode, retry+1, maxRetries, ja3hash))
				continue // Retry with next proxy
			}
			if challenged {
				writeLog(fmt.Sprintf("[CHALLENGED] %s via %s (challenge detected) [retry %d/%d] JA3: %s", url, proxy, retry+1, maxRetries, ja3hash))
				continue // Retry with next proxy
			}
			writeLog(fmt.Sprintf("[SUCCESS] %s via %s (status: %d) JA3: %s", url, proxy, resp.StatusCode, ja3hash))
			success = true
			break // Success, stop retrying
		}
		if !success {
			writeLog(fmt.Sprintf("[FAIL] %s (all proxies failed, blocked, or challenged)", url))
		}
		delay := rand.Intn(settings.DelayMax-settings.DelayMin+1) + settings.DelayMin
		writeLog(fmt.Sprintf("[DEBUG] Sleeping for %d ms", delay))
		select {
		case <-ctx.Done():
			writeLog("[INFO] Scraping stopped by user.")
			return
		case <-time.After(time.Duration(delay) * time.Millisecond):
		}
	}
	writeLog("[INFO] Scraping finished.")
}

type SessionConfig struct {
	URLs                []string `yaml:"urls"`
	Proxies             []string `yaml:"proxies"`
	NumRequests         int      `yaml:"num_requests"`
	DelayMin            int      `yaml:"delay_min"`
	DelayMax            int      `yaml:"delay_max"`
	TLSProfile          string   `yaml:"tls_profile"`
	RequestType         string   `yaml:"request_type"`
	PostBody            string   `yaml:"post_body"`
	AdvancedClientHello string   `yaml:"advanced_client_hello"`
	FingerprintPoolPath string   `yaml:"fingerprint_pool_path"`
}

func loadSessionConfig(path string, urlEntry, proxyEntry, numRequests, delayMin, delayMax *widget.Entry, tlsSelect, requestType *widget.Select, postBodyEntry, advancedEntry *widget.Entry) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg SessionConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return err
	}
	urlEntry.SetText(strings.Join(cfg.URLs, "\n"))
	proxyEntry.SetText(strings.Join(cfg.Proxies, "\n"))
	numRequests.SetText(fmt.Sprintf("%d", cfg.NumRequests))
	delayMin.SetText(fmt.Sprintf("%d", cfg.DelayMin))
	delayMax.SetText(fmt.Sprintf("%d", cfg.DelayMax))
	tlsSelect.SetSelected(cfg.TLSProfile)
	requestType.SetSelected(cfg.RequestType)
	postBodyEntry.SetText(cfg.PostBody)
	advancedEntry.SetText(cfg.AdvancedClientHello)
	if cfg.FingerprintPoolPath != "" {
		_ = loadFingerprintPoolFromFile(cfg.FingerprintPoolPath)
	}
	return nil
}

func saveSessionConfig(path string, urlEntry, proxyEntry, numRequests, delayMin, delayMax *widget.Entry, tlsSelect, requestType *widget.Select, postBodyEntry, advancedEntry *widget.Entry) error {
	cfg := SessionConfig{
		URLs:                splitAndTrim(urlEntry.Text),
		Proxies:             splitAndTrim(proxyEntry.Text),
		NumRequests:         atoiOrZero(numRequests.Text),
		DelayMin:            atoiOrZero(delayMin.Text),
		DelayMax:            atoiOrZero(delayMax.Text),
		TLSProfile:          tlsSelect.Selected,
		RequestType:         requestType.Selected,
		PostBody:            postBodyEntry.Text,
		AdvancedClientHello: advancedEntry.Text,
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func main() {
	a := app.New()
	w := a.NewWindow("HTTPS Request Tool (TLS Fingerprint Spoofing)")
	w.Resize(fyne.NewSize(700, 600))

	// Input fields
	urlEntry := widget.NewMultiLineEntry()
	urlEntry.SetPlaceHolder("Enter target URLs (one per line)")

	proxyEntry := widget.NewMultiLineEntry()
	proxyEntry.SetPlaceHolder("Enter proxies (user:pass@ip:port, one per line)")

	numRequests := widget.NewEntry()
	numRequests.SetPlaceHolder("Number of requests")
	numRequests.SetText("10")

	delayMin := widget.NewEntry()
	delayMin.SetPlaceHolder("Min delay (ms)")
	delayMin.SetText("500")
	delayMax := widget.NewEntry()
	delayMax.SetPlaceHolder("Max delay (ms)")
	delayMax.SetText("2000")

	tlsProfiles := []string{"Chrome", "Firefox", "Safari", "Random", "Advanced"}
	tlsSelect := widget.NewSelect(tlsProfiles, nil)
	tlsSelect.SetSelected("Random")

	requestTypes := []string{"GET", "POST"}
	requestType := widget.NewSelect(requestTypes, nil)
	requestType.SetSelected("GET")

	postBodyEntry := widget.NewMultiLineEntry()
	postBodyEntry.SetPlaceHolder("POST body (for POST requests)")

	advancedEntry := widget.NewMultiLineEntry()
	advancedEntry.SetPlaceHolder("Advanced ClientHello config (JSON, e.g. {\"ciphers\":[4865,4866]})")
	advancedEntry.Hide()

	tlsSelect.OnChanged = func(val string) {
		if val == "Advanced" {
			advancedEntry.Show()
		} else {
			advancedEntry.Hide()
		}
	}

	logOutput := widget.NewMultiLineEntry()
	logOutput.SetPlaceHolder("Logs will appear here...")
	logOutput.SetMinRowsVisible(10)
	logOutput.Disable()

	// Context and cancel function for stopping
	var scrapeCancel context.CancelFunc

	// Buttons
	startBtn := widget.NewButtonWithIcon("Start", theme.MediaPlayIcon(), func() {
		if scrapeCancel != nil {
			scrapeCancel() // Cancel any previous run
		}
		settings, err := parseSettings(urlEntry, proxyEntry, numRequests, delayMin, delayMax, tlsSelect, requestType, postBodyEntry, advancedEntry)
		if err != nil {
			logOutput.SetText(logOutput.Text + "\n[ERROR] " + err.Error())
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		scrapeCancel = cancel
		go runScraper(ctx, settings, func(msg string) {
			logOutput.SetText(logOutput.Text + "\n" + msg)
		})
	})
	stopBtn := widget.NewButtonWithIcon("Stop", theme.MediaStopIcon(), func() {
		if scrapeCancel != nil {
			scrapeCancel()
			logOutput.SetText(logOutput.Text + "\n[INFO] Stop pressed. Scraping will stop shortly.")
		}
	})

	// Config buttons (placeholders)
	loadConfigBtn := widget.NewButton("Load Config", func() {
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			path := reader.URI().Path()
			err = loadSessionConfig(path, urlEntry, proxyEntry, numRequests, delayMin, delayMax, tlsSelect, requestType, postBodyEntry, advancedEntry)
			if err != nil {
				dialog.ShowError(err, w)
			} else {
				dialog.ShowInformation("Success", "Config loaded!", w)
			}
		}, w)
	})
	saveConfigBtn := widget.NewButton("Save Config", func() {
		dialog.ShowFileSave(func(writer fyne.URIWriteCloser, err error) {
			if err != nil || writer == nil {
				return
			}
			defer writer.Close()
			path := writer.URI().Path()
			err = saveSessionConfig(path, urlEntry, proxyEntry, numRequests, delayMin, delayMax, tlsSelect, requestType, postBodyEntry, advancedEntry)
			if err != nil {
				dialog.ShowError(err, w)
			} else {
				dialog.ShowInformation("Success", "Config saved!", w)
			}
		}, w)
	})

	// Add a button to load the fingerprint pool
	loadPoolBtn := widget.NewButton("Load Fingerprint Pool", func() {
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			path := reader.URI().Path()
			err = loadFingerprintPoolFromFile(path)
			if err != nil {
				dialog.ShowError(err, w)
			} else {
				dialog.ShowInformation("Success", "Fingerprint pool loaded!", w)
			}
		}, w)
	})

	// Layout
	form := container.NewVBox(
		widget.NewLabel("Target URLs:"), urlEntry,
		widget.NewLabel("Proxies:"), proxyEntry,
		container.NewGridWithColumns(3, numRequests, delayMin, delayMax),
		container.NewGridWithColumns(2, tlsSelect, requestType),
		loadPoolBtn,
		advancedEntry,
		widget.NewLabel("POST Body (optional):"), postBodyEntry,
		container.NewGridWithColumns(2, startBtn, stopBtn),
		container.NewGridWithColumns(2, loadConfigBtn, saveConfigBtn),
		widget.NewLabel("Log Output:"), logOutput,
	)

	w.SetContent(container.New(layout.NewVBoxLayout(), form))
	w.ShowAndRun()
}
