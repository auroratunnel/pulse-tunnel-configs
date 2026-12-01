// =============================================================================
// pulse-go — the Golang installer for the Pulse Tunnel stack.
//
// A faithful Go port of install/pulse-install.sh: same11 phases + extras, same
// configs (configs.go), same listener verification and the same verdict lines
// the workflow polls (ALL PORTS ACTIVE / SOME PORTS MISSING). Stdlib only —
// `go build` needs no module downloads, so the Actions runner compiles it
// without touching the network for dependencies.
//
// Usage:
//
//	pulse-go --ip <public-ip> [--pki-b64 <base64-tar>] [--skip-verify]
//
// --pki-b64  tar.gz (base64) holding ca.crt/server.crt/server.key. Supplying it
//
//	makes the new VPS serve OpenVPN with the SAME CA already embedded
//	in the shipped client profiles — without it, existing profiles
//	would fail server verification.
//
// SAFE TO RE-RUN: every step is idempotent, exactly like the bash original.
// =============================================================================
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Fixed credentials / versions — identical to pulse-install.sh. The UUID,
// Trojan/SS passwords and the WireGuard keypair are shared with the shipped
// app payloads; the tunnel password is generated once per box and kept on
// disk (see tunnelPass) so re-running never invalidates saved payloads.
// ---------------------------------------------------------------------------
const (
	xrayVer      = "26.11.9"
	uuid         = "53bf28a5-a3f1-4f03-8d87-70b1b40e291a"
	trojanPass   = "15ec32096d7834d6bcadc48e8073a974"
	ssPass       = "73c76bbb056eeb85de5d7c21f1df8f4b"
	ssMethod     = "aes-256-gcm"
	wgServerPriv = "yCyglpigWjSBVMgESK8QMDu9TghO0ex7fZFHXNGFln4="
	wgClientPub  = "PH1sTglh9HNOaZI7s+WA/LrZU73UsucDVXoV2Lm/MGE="
	badvpnURL    = "https://raw.githubusercontent.com/auroratunnel/pulse-tunnel-configs/main/install/badvpn-udpgw"
	hysteriaVer  = "2.6.1"
	ovpnUser     = "pulse:a0Q8W7FtyytEwOjZ"
)

var (
	ip         string
	pkiB64     string
	skipVerify bool

	tStart = time.Now()
	tLast  = tStart
)

// ---------------------------------------------------------------------------
// Logging — same shape as the bash log/ok/warn/die, including the per-line
// elapsed time (the workflow's own timestamps all record the same instant,
// so the installer's own timing is what shows where the minutes went).
// ---------------------------------------------------------------------------
func logStep(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	now := time.Now()
	fmt.Printf("\033[1;36m[pulse]\033[0m %s  \033[2m(+%ds, total %ds)\033[0m\n",
		msg, int(now.Sub(tLast).Seconds()), int(now.Sub(tStart).Seconds()))
	tLast = now
}

func ok(format string, a ...any) {
	fmt.Printf("  \033[1;32mOK\033[0m   %s\n", fmt.Sprintf(format, a...))
}

func warn(format string, a ...any) {
	fmt.Printf("  \033[1;33mWARN\033[0m %s\n", fmt.Sprintf(format, a...))
}

func die(msg string) {
	fmt.Fprintf(os.Stderr, "  \033[1;31mFAIL\033[0m %s\n", msg)
	// The workflow polls this log for a verdict (ALL PORTS ACTIVE / SOME PORTS
	// MISSING). An abort that writes neither leaves it polling for the full
	// 25-minute window; emitting one here makes the run fail in seconds while
	// still showing the real reason — same contract as bash die().
	fmt.Printf("SOME PORTS MISSING — aborted: %s\n", msg)
	os.Exit(1)
}

// ---------------------------------------------------------------------------
// Command helpers. CombinedOutput replaces bash's >/dev/null 2>&1 redirections:
// output is captured, printed only when a step explicitly wants it.
// ---------------------------------------------------------------------------
func sh(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// shIn feeds stdin (chpasswd, iptables-restore).
func shIn(stdin, name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

// shCwd runs in dir (easyrsa needs cwd=PKI_DIR).
func shCwd(dir, name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	return string(out), err
}

// ---------------------------------------------------------------------------
// File helpers.
// ---------------------------------------------------------------------------
func mustWrite(path, content string, mode os.FileMode) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		die("mkdir " + filepath.Dir(path) + ": " + err.Error())
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		die("write " + path + ": " + err.Error())
	}
	// Explicit chmod: WriteFile only applies mode on create, and every one of
	// these files must hold its mode on a RE-run too (keys stay 600).
	if err := os.Chmod(path, mode); err != nil {
		die("chmod " + path + ": " + err.Error())
	}
}

// installCopy = bash `install -m <mode>` (read src, replace dst, set mode).
func installCopy(src, dst string, mode os.FileMode) {
	b, err := os.ReadFile(src)
	if err != nil {
		die("read " + src + ": " + err.Error())
	}
	mustWrite(dst, string(b), mode)
}

func download(url, dst string, timeout time.Duration) error {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

// unzipEntry extracts one entry of a zip (xray binary) to dst.
func unzipEntry(zipPath, entry, dst string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		if f.Name != entry {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		out, err := os.Create(dst)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		return err
	}
	return fmt.Errorf("entry %s not found in %s", entry, zipPath)
}

// untarGz extracts the three PKI files (flattened to dir root — the tar holds
// them at root anyway, and Base() also rules out any path traversal).
func untarGz(tgz, dir string) error {
	f, err := os.Open(tgz)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if base != "ca.crt" && base != "server.crt" && base != "server.key" {
			continue
		}
		out, err := os.Create(filepath.Join(dir, base))
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return err
		}
		out.Close()
	}
}

// randAlnum — the tunnel credential: n alphanumeric chars, JSON/YAML safe.
// (bash: openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | cut -c1-24. The
// modulo bias below is irrelevant for a per-box tunnel password.)
func randAlnum(n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for {
		buf := make([]byte, 64)
		if _, err := rand.Read(buf); err != nil {
			die("random: " + err.Error())
		}
		var b strings.Builder
		for _, c := range buf {
			b.WriteByte(chars[int(c)%len(chars)])
		}
		s := b.String()
		if len(s) >= n {
			return s[:n]
		}
	}
}

func appendFile(path, content string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	f.WriteString(content)
	f.Close()
}

// printTail — last n lines, indented, for build/easyrsa failure output.
func printTail(s string, n int) {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for _, l := range lines {
		fmt.Printf("    %s\n", l)
	}
}

// ---------------------------------------------------------------------------
// systemctl helpers.
// ---------------------------------------------------------------------------
func svcEnable(u string) { _, _ = sh("systemctl", "enable", u) }

func svcRestart(u string) {
	if _, err := sh("systemctl", "restart", u); err != nil {
		warn("restart %s", u)
	}
}

func svcActive(u string) bool {
	_, err := sh("systemctl", "is-active", u)
	return err == nil
}

// ---------------------------------------------------------------------------
// ss helpers — listener discovery for the extras + the final verification.
// ---------------------------------------------------------------------------
func ssOut(proto string) string {
	args := []string{"-tlnH"}
	if proto == "udp" {
		args = []string{"-ulnH"}
	}
	out, _ := sh("ss", args...)
	return out
}

// extListens: port bound to a NON-loopback local address (column 4 of ss -H).
// systemd-resolved's 127.0.0.53:53 must never count as "port 53 open" — a
// naive :53 match would pass while the port stays closed to the outside.
func extListens(proto, port string) bool {
	for _, line := range strings.Split(ssOut(proto), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := f[3]
		if strings.HasSuffix(local, ":"+port) &&
			!strings.HasPrefix(local, "127.") &&
			!strings.HasPrefix(local, "[::1]") {
			return true
		}
	}
	return false
}

var reCache = map[string]*regexp.Regexp{}

// portRe mirrors bash grep -qE "[:.]PORT\b" over the ss output.
func portRe(port string) *regexp.Regexp {
	if r, ok := reCache[port]; ok {
		return r
	}
	r := regexp.MustCompile(`[:.]` + port + `\b`)
	reCache[port] = r
	return r
}

// ---------------------------------------------------------------------------
// Panel SSH key — delivered as /tmp/pulse_authorized_key whenever key auth is
// on. Authorizing it here is what makes every future install, reset and
// uninstall password-free.
//
// Panel-exclusive access (admin rule): the key REPLACES root's authorized_keys
// and root password login is switched off, so once a box is installed from the
// panel NO other SSH client can get in. The payload `tunnel` account keeps
// password auth, and the provider console stays untouched (emergency path).
// Skipped entirely when no key was delivered.
// ---------------------------------------------------------------------------
func panelKeyBlock() {
	if _, err := os.Stat("/tmp/pulse_authorized_key"); err != nil {
		return
	}
	if err := os.MkdirAll("/root/.ssh", 0700); err != nil {
		die("mkdir /root/.ssh: " + err.Error())
	}
	os.Chmod("/root/.ssh", 0700) // chmod every run, like bash
	key, err := os.ReadFile("/tmp/pulse_authorized_key")
	if err != nil {
		die("read /tmp/pulse_authorized_key: " + err.Error())
	}
	mustWrite("/root/.ssh/authorized_keys", string(key), 0600)
	if homes, err := filepath.Glob("/home/*/.ssh/authorized_keys"); err == nil {
		for _, h := range homes {
			os.Remove(h)
		}
	}
	os.Remove("/tmp/pulse_authorized_key")
	ok("panel SSH key is the ONLY authorized key — every other key removed")

	if _, err := os.Stat("/etc/ssh/sshd_config"); err != nil {
		return
	}
	os.MkdirAll("/etc/ssh/sshd_config.d", 0755)
	// Debian/Ubuntu Include this drop-in near the top and sshd keeps the FIRST
	// value it sees — prepend the Include when a stripped image lacks it so
	// these directives always win.
	if b, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
		if !strings.Contains(string(b), "sshd_config.d/*.conf") {
			mustWrite("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n"+string(b), 0644)
		}
	}
	mustWrite("/etc/ssh/sshd_config.d/99-pulse-panel.conf", sshdDropIn, 0644)
	if _, err := sh("/usr/sbin/sshd", "-t"); err == nil {
		if _, err := sh("systemctl", "reload", "ssh"); err != nil {
			_, _ = sh("systemctl", "reload", "sshd")
		}
		ok("sshd locked: root accepts the panel key only — external terminals cannot log in")
	} else {
		warn("sshd config test failed — hardening written, reload skipped")
	}
}

// ---------------------------------------------------------------------------
// tunnel credential — stable across re-runs. One random password serves the
// xray SOCKS5 inbound (1080), Hysteria2 auth (36712) and the `tunnel` SSH
// account. Generated once, kept on disk; printed only in the final banner.
// ---------------------------------------------------------------------------
func tunnelPass() string {
	if b, err := os.ReadFile("/etc/pulse/tunnel.pass"); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	os.MkdirAll("/etc/pulse", 0755)
	pass := randAlnum(24)
	mustWrite("/etc/pulse/tunnel.pass", pass, 0600)
	return pass
}

// ---------------------------------------------------------------------------
// 1/11 packages
// ---------------------------------------------------------------------------
func phasePackages() {
	logStep("1/11 packages")
	pkgs := []string{
		"nginx", "libnginx-mod-stream",
		"openvpn", "easy-rsa",
		"stunnel4",
		"openssh-server",
		"websockify", "socat",
		"curl", "wget", "unzip", "zip", "ca-certificates", "openssl",
		"iptables",
		// NB: no build toolchain here — build-essential + cmake + git + nss
		// headers (~90 MB) exist only to compile badvpn, which stage 4 fetches
		// as a prebuilt binary; they are installed just-in-time in stage 4's
		// source-build fallback instead.
	}
	_, _ = sh("apt-get", "update", "-qq")
	// NB: Go forbids mixing literal arguments with a final `...` spread, so
	// the apt verb rides inside the slice.
	quiet := append([]string{"install", "-y", "-qq"}, pkgs...)
	if _, err := sh("apt-get", quiet...); err != nil {
		// Retry visible (not -qq-silenced): a failed quiet install must show why.
		vis := append([]string{"install", "-y"}, pkgs...)
		if _, err2 := sh("apt-get", vis...); err2 != nil {
			die("apt-get install failed")
		}
	}
	ok("packages installed")
}

// ---------------------------------------------------------------------------
// 2/11 xray
// ---------------------------------------------------------------------------
func phaseXray() {
	logStep("2/11 xray")
	cur, _ := sh("/usr/local/bin/xray", "version")
	if !strings.Contains(cur, "Xray "+xrayVer) {
		tmp, err := os.MkdirTemp("", "pulse-go")
		if err != nil {
			die("mktemp: " + err.Error())
		}
		defer os.RemoveAll(tmp)
		zipPath := filepath.Join(tmp, "x.zip")
		url := "https://github.com/XTLS/Xray-core/releases/download/v" + xrayVer + "/Xray-linux-64.zip"
		if err := download(url, zipPath, 5*time.Minute); err != nil {
			die("xray download failed: " + err.Error())
		}
		if err := unzipEntry(zipPath, "xray", filepath.Join(tmp, "xray")); err != nil {
			die("xray unzip failed: " + err.Error())
		}
		installCopy(filepath.Join(tmp, "xray"), "/usr/local/bin/xray", 0755)
	}
	// First line of the version, indented (bash: xray version | head -1).
	if out, err := sh("/usr/local/bin/xray", "version"); err == nil {
		if line := strings.SplitN(out, "\n", 2)[0]; line != "" {
			fmt.Printf("    %s\n", line)
		}
	}
	if _, err := sh("id", "xray"); err != nil {
		_, _ = sh("useradd", "--system", "--home", "/var/lib/xray", "--shell", "/usr/sbin/nologin", "xray")
	}
	os.MkdirAll("/usr/local/etc/xray", 0755)
	os.MkdirAll("/var/lib/xray", 0755)
	_, _ = sh("chown", "-R", "xray:xray", "/var/lib/xray")
	ok("xray ready")
}

// ---------------------------------------------------------------------------
// 3/11 xray config (10 inbounds)
// ---------------------------------------------------------------------------
func phaseXrayConfig() {
	logStep("3/11 xray config (10 inbounds)")
	repl := strings.NewReplacer(
		"{{UUID}}", uuid,
		"{{TROJAN}}", trojanPass,
		"{{SSPASS}}", ssPass,
		"{{SSMETHOD}}", ssMethod,
		"{{TUNNELPASS}}", tunnelPassValue,
	)
	mustWrite("/usr/local/etc/xray/config.json", repl.Replace(xrayConfigJSON), 0644)

	// Validate before we ever restart the service.
	if _, err := sh("/usr/local/bin/xray", "run", "-test", "-config", "/usr/local/etc/xray/config.json"); err != nil {
		die("xray config failed validation")
	}
	mustWrite("/etc/systemd/system/xray.service", xrayUnit, 0644)
	_, _ = sh("systemctl", "daemon-reload")
	svcEnable("xray")
	ok("xray config valid + unit installed")
}

// ---------------------------------------------------------------------------
// 4/11 badvpn-udpgw — prebuilt binary first (114 KB, no compile), source build
// only as fallback.
// ---------------------------------------------------------------------------
func badvpnRuns(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.Mode()&0111 == 0 {
		return false
	}
	out, _ := sh(path, "--help")
	return strings.Contains(strings.ToLower(out), "udpgw")
}

func phaseBadvpn() {
	logStep("4/11 badvpn-udpgw")
	const bin = "/usr/local/bin/badvpn-udpgw"

	if badvpnRuns(bin) {
		ok("badvpn already present")
	} else if err := download(badvpnURL, bin+".part", 90*time.Second); err == nil &&
		func() bool {
			if err := os.Rename(bin+".part", bin); err != nil {
				return false
			}
			os.Chmod(bin, 0755)
			return badvpnRuns(bin)
		}() {
		os.Remove(bin + ".part")
		ok("prebuilt badvpn-udpgw installed (114 KB, no compile)")
	} else {
		os.Remove(bin + ".part")
		warn("prebuilt download unavailable — falling back to a source build")
		// Just-in-time: only a fallback build ever needs these.
		if _, err := sh("apt-get", "install", "-y", "-qq",
			"build-essential", "cmake", "pkg-config", "git", "libnspr4-dev", "libnss3-dev"); err != nil {
			die("build toolchain install failed")
		}
		tmp, err := os.MkdirTemp("", "pulse-go-build")
		if err != nil {
			die("mktemp: " + err.Error())
		}
		defer os.RemoveAll(tmp)
		blog := filepath.Join(tmp, "build.log")
		runLogged := func(dir, name string, args ...string) error {
			c := exec.Command(name, args...)
			c.Dir = dir
			out, err := c.CombinedOutput()
			appendFile(blog, string(out))
			return err
		}
		buildOK := runLogged(tmp, "git", "clone", "--depth", "1",
			"https://github.com/ambrop72/badvpn.git", filepath.Join(tmp, "badvpn")) == nil
		if buildOK {
			bdir := filepath.Join(tmp, "badvpn")
			buildOK = runLogged(bdir, "mkdir", "-p", "build") == nil
		}
		if buildOK {
			// The CMake option is BUILD_UDPGW (there is no BUILD_BADVPN-UDPGW;
			// the bogus name is accepted silently and builds nothing), and the
			// binary lands at build/udpgw/badvpn-udpgw — both bugs are why the
			// fallback never worked on a fresh box in the bash original.
			buildOK = runLogged(filepath.Join(tmp, "badvpn", "build"), "cmake", "..",
				"-DCMAKE_BUILD_TYPE=Release", "-DBUILD_NOTHING_BY_DEFAULT=1", "-DBUILD_UDPGW=1") == nil
		}
		if buildOK {
			buildOK = runLogged(tmp, "make", "-C", filepath.Join(tmp, "badvpn", "build"),
				"-j", strconv.Itoa(runtime.NumCPU())) == nil
		}
		if buildOK {
			found := ""
			_ = filepath.Walk(filepath.Join(tmp, "badvpn", "build"), func(p string, info os.FileInfo, err error) error {
				if err == nil && info != nil && !info.IsDir() && info.Name() == "badvpn-udpgw" && info.Mode()&0111 != 0 {
					found = p
					return filepath.SkipAll
				}
				return nil
			})
			if found != "" {
				installCopy(found, bin, 0755)
			}
		}
		if !badvpnRuns(bin) {
			warn("badvpn build failed — last output:")
			if b, err := os.ReadFile(blog); err == nil {
				printTail(string(b), 25)
			}
		}
	}
	if !badvpnRuns(bin) {
		die("badvpn-udpgw unavailable")
	}
	if out, err := sh(bin, "--help"); err == nil || out != "" {
		if line := strings.SplitN(out, "\n", 2)[0]; line != "" {
			fmt.Printf("    %s\n", line)
		}
	}
	ok("badvpn ready")

	mustWrite("/etc/systemd/system/badvpn-udpgw@.service", badvpnUnit, 0644)
	_, _ = sh("systemctl", "daemon-reload")
	for p := 7100; p <= 7900; p += 100 {
		svcEnable(fmt.Sprintf("badvpn-udpgw@%d.service", p))
	}
	ok("badvpn units 7100-7900 enabled")
}

// ---------------------------------------------------------------------------
// 5/11 TLS certs — front cert fresh with THIS box's IP in the SAN; copied to
// stunnel so both share it.
// ---------------------------------------------------------------------------
func phaseCerts() {
	logStep("5/11 certificates")
	certTxt, _ := sh("openssl", "x509", "-in", "/etc/nginx/pulse.crt", "-noout", "-text")
	if !strings.Contains(certTxt, "IP Address:"+ip) {
		if _, err := sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650",
			"-keyout", "/etc/nginx/pulse.key", "-out", "/etc/nginx/pulse.crt",
			"-subj", "/CN=PulseTunnel",
			"-addext", "subjectAltName=IP:"+ip+",DNS:localhost,DNS:pulse.local"); err != nil {
			warn("openssl front cert: %v", err) // nginx -t below is the real gate
		}
		os.Chmod("/etc/nginx/pulse.key", 0600)
		ok("nginx front cert issued for %s", ip)
	} else {
		ok("nginx front cert already valid for %s", ip)
	}
	os.MkdirAll("/etc/stunnel", 0755)
	installCopy("/etc/nginx/pulse.crt", "/etc/stunnel/pulse.crt", 0644)
	installCopy("/etc/nginx/pulse.key", "/etc/stunnel/pulse.key", 0600)
}

// ---------------------------------------------------------------------------
// 6/11 nginx (stream SNI router + WS/gRPC locations)
// ---------------------------------------------------------------------------
func phaseNginx() {
	logStep("6/11 nginx (stream SNI router + WS/gRPC locations)")
	mustWrite("/etc/nginx/sites-available/pulse", nginxPulse, 0644)
	mustWrite("/etc/nginx/pulse-locations.conf", nginxLocations, 0644)
	os.MkdirAll("/etc/nginx/stream.d", 0755)
	mustWrite("/etc/nginx/stream.d/sni.conf", nginxSNI, 0644)

	// ln -sfn — replace whatever is enabled.
	os.Remove("/etc/nginx/sites-enabled/pulse")
	if err := os.Symlink("/etc/nginx/sites-available/pulse", "/etc/nginx/sites-enabled/pulse"); err != nil {
		die("symlink sites-enabled/pulse: " + err.Error())
	}
	// Debian ships sites-enabled/default with `listen 80 default_server`, which
	// collides with ours: nginx then refuses to start (duplicate default server).
	os.Remove("/etc/nginx/sites-enabled/default")

	// Make sure the stream block exists exactly once.
	if b, err := os.ReadFile("/etc/nginx/nginx.conf"); err == nil {
		if !regexp.MustCompile(`(?m)^\s*stream\s*\{`).Match(b) {
			appendFile("/etc/nginx/nginx.conf", nginxStreamBlock)
			ok("stream block appended to nginx.conf")
		}
	}
	tuneNginxCapacity()
	if _, err := sh("nginx", "-t"); err != nil {
		die("nginx config test failed")
	}
	ok("nginx config valid")
}

// tuneNginxCapacity raises the per-worker connection ceiling for a 500+ user
// box (stock events{} allows ~1024 sockets and one user holds several: WS +
// SNI + health). It only ever acts when the value is genuinely low, keeps a
// rollback copy in memory, and restores it the moment `nginx -t` complains —
// a tuning knob can never be what breaks an install.
func tuneNginxCapacity() {
	const path = "/etc/nginx/nginx.conf"
	b, err := os.ReadFile(path)
	if err != nil {
		warn("nginx.conf read: %v", err)
		return
	}
	re := regexp.MustCompile(`(?m)^(\s*)worker_connections\s+\d+\s*;`)
	m := re.FindSubmatch(b)
	if m == nil {
		ok("nginx worker_connections not set explicitly (stock default kept)")
		return
	}
	cur, _ := strconv.Atoi(strings.TrimSpace(string(m[0])))
	if cur >= 4096 {
		ok(fmt.Sprintf("nginx worker_connections already %d", cur))
		return
	}
	backup := append([]byte(nil), b...)
	out := re.ReplaceAll(b, []byte("${1}worker_connections 8192;"))
	if !regexp.MustCompile(`(?m)^\s*worker_rlimit_nofile`).Match(out) {
		out = regexp.MustCompile(`(?m)^events\s*\{`).
			ReplaceAll(out, []byte("worker_rlimit_nofile 262144;\nevents {"))
	}
	if err := os.WriteFile(path, out, 0644); err != nil {
		warn("nginx capacity write: %v", err)
		return
	}
	if _, err := sh("nginx", "-t"); err != nil {
		if err := os.WriteFile(path, backup, 0644); err != nil {
			warn("nginx capacity ROLLBACK FAILED: %v", err)
			return
		}
		warn("nginx capacity tuning rejected by nginx -t — stock values kept")
		return
	}
	ok(fmt.Sprintf("nginx worker_connections %d -> 8192", cur))
}

// ---------------------------------------------------------------------------
// 7/11 stunnel (222, 777 -> sshd)
// ---------------------------------------------------------------------------
func phaseStunnel() {
	logStep("7/11 stunnel4 (222, 777 -> sshd)")
	mustWrite("/etc/stunnel/stunnel.conf", stunnelConf, 0644)
	os.MkdirAll("/run/stunnel4", 0755)
	_, _ = sh("chown", "stunnel4:stunnel4", "/run/stunnel4")
	ok("stunnel config written")
}

// ---------------------------------------------------------------------------
// 8/11 websockify (SSH over WS on 10080)
// ---------------------------------------------------------------------------
func phaseSshWs() {
	logStep("8/11 websockify (SSH over WS on 10080)")
	mustWrite("/etc/systemd/system/ssh-ws.service", sshwUnit, 0644)
	_, _ = sh("systemctl", "daemon-reload")
	if _, err := sh("systemctl", "enable", "--now", "ssh-ws.service"); err != nil {
		warn("ssh-ws enable")
	}
	ok("ssh-ws enabled")
}

// ---------------------------------------------------------------------------
// 9/11 openvpn (8443 tcp + 1194 udp)
// ---------------------------------------------------------------------------
func phaseOpenvpn() {
	logStep("9/11 openvpn (8443 tcp + 1194 udp)")
	const ovpnDir = "/etc/openvpn"
	pkiDir := ovpnDir + "/pulse-pki"
	os.MkdirAll(pkiDir+"/pki/issued", 0755)
	os.MkdirAll(pkiDir+"/pki/private", 0755)

	if pkiB64 != "" {
		tmp, err := os.MkdirTemp("", "pulse-go-pki")
		if err != nil {
			die("mktemp: " + err.Error())
		}
		raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(pkiB64))
		if decErr == nil {
			tgz := filepath.Join(tmp, "pki.tgz")
			if err := os.WriteFile(tgz, raw, 0600); err == nil {
				decErr = untarGz(tgz, tmp)
			}
		}
		if decErr == nil {
			need := []string{"ca.crt", "server.crt", "server.key"}
			all := true
			for _, n := range need {
				if _, err := os.Stat(filepath.Join(tmp, n)); err != nil {
					all = false
					break
				}
			}
			if all {
				installCopy(filepath.Join(tmp, "ca.crt"), pkiDir+"/pki/ca.crt", 0644)
				installCopy(filepath.Join(tmp, "server.crt"), pkiDir+"/pki/issued/server.crt", 0644)
				installCopy(filepath.Join(tmp, "server.key"), pkiDir+"/pki/private/server.key", 0600)
				ok("reused the shipped CA so existing client profiles keep verifying")
			} else {
				warn("--pki-b64 supplied but unreadable — generating a fresh CA instead")
				pkiB64 = ""
			}
		} else {
			warn("--pki-b64 supplied but unreadable — generating a fresh CA instead")
			pkiB64 = ""
		}
		os.RemoveAll(tmp)
	}

	if _, err := os.Stat(pkiDir + "/pki/ca.crt"); err != nil {
		logStep("    generating a fresh OpenVPN CA")
		easyrsa, err := exec.LookPath("easyrsa")
		if err != nil {
			easyrsa = "/usr/share/easy-rsa/easyrsa"
		}
		// --batch is a GLOBAL option in EasyRSA 3.2.x (Debian 13): written
		// after the subcommand it is rejected, build-ca never runs and
		// build-server-full then fails on "Missing expected CA file".
		// Put it first. Output is captured so a failure shows the real reason.
		var ealog strings.Builder
		var runErr error
		for _, args := range [][]string{
			{"--batch", "init-pki"},
			{"--batch", "build-ca", "nopass"},
			{"--batch", "build-server-full", "server", "nopass"},
		} {
			out, err := shCwd(pkiDir, easyrsa, args...)
			ealog.WriteString(out)
			if err != nil {
				runErr = err
				break
			}
		}
		if runErr != nil {
			warn("easy-rsa failed — last output:")
			printTail(ealog.String(), 20)
			die("OpenVPN CA generation failed")
		}
		ok("fresh CA generated (REPOINT WILL NEED TO RE-EMBED IT)")
	}

	mustWrite(ovpnDir+"/check_auth.sh", checkAuthScript, 0755)
	mustWrite(ovpnDir+"/pulse-users", ovpnUser+"\n", 0644)
	// check_auth.sh runs as `nobody` (the server config drops privileges), so
	// a root-only 600 file makes its grep fail with "Permission denied" — auth
	// then never completes and every client hangs forever. chown + chmod 400.
	_, _ = sh("chown", "nobody:nogroup", ovpnDir+"/pulse-users")
	os.Chmod(ovpnDir+"/pulse-users", 0400)

	os.MkdirAll(ovpnDir+"/server", 0755)
	writeOvpn := func(name, port, proto, subnet, status string) {
		repl := strings.NewReplacer(
			"{{PORT}}", port, "{{PROTO}}", proto,
			"{{SUBNET}}", subnet, "{{STATUS}}", status,
		)
		mustWrite(ovpnDir+"/server/"+name, repl.Replace(ovpnTemplate), 0644)
	}
	writeOvpn("pulse.conf", "8443", "tcp-server", "10.8.0.0", "/var/log/openvpn-pulse-status.log")
	writeOvpn("pulse1194.conf", "1194", "udp", "10.8.1.0", "/var/log/openvpn-pulse1194-status.log")
	svcEnable("openvpn-server@pulse")
	svcEnable("openvpn-server@pulse1194")
	ok("openvpn configs written")
}

// ---------------------------------------------------------------------------
// 10/11 ip_forward + iptables
// ---------------------------------------------------------------------------
func phaseFirewall() {
	logStep("10/11 ip_forward + iptables")
	os.MkdirAll("/etc/sysctl.d", 0755)
	mustWrite("/etc/sysctl.d/99-pulse-forward.conf", "net.ipv4.ip_forward=1\n", 0644)
	_, _ = sh("sysctl", "-p", "/etc/sysctl.d/99-pulse-forward.conf")

	// Throughput tuning for a 500+ user box: BBR holds up under loss, the
	// backlog/somaxconn values stop the accept queue from becoming the real
	// connection cap, and the socket buffers let long-haul links run at line
	// rate. Errors are ignored on purpose — a kernel missing a knob must not
	// fail an install (mirrors the classic installer's 99-pulse-speed.conf).
	mustWrite("/etc/sysctl.d/99-pulse-speed.conf", sysctlSpeed, 0644)
	_, _ = sh("sysctl", "-p", "/etc/sysctl.d/99-pulse-speed.conf")
	ok("kernel speed tuning applied (bbr + fq + backlog)")

	os.MkdirAll("/etc/iptables", 0755)
	iface := ""
	if out, err := sh("ip", "-4", "route", "show", "default"); err == nil {
		if f := strings.Fields(out); len(f) > 4 {
			iface = f[4] // awk '{print $5; exit}'
		}
	}
	if iface == "" {
		iface = "eth0"
	}
	mustWrite("/etc/iptables/rules.v4", strings.ReplaceAll(iptablesRules, "{{IFACE}}", iface), 0644)
	if f, err := os.Open("/etc/iptables/rules.v4"); err == nil {
		cmd := exec.Command("iptables-restore")
		cmd.Stdin = f
		_ = cmd.Run() // bash: iptables-restore < rules || true
		f.Close()
	}
	mustWrite("/etc/rc.local", rcLocal, 0755)
	ok("forwarding + NAT masquerade on %s", iface)
	phaseIface = iface // remembered for the wireguard extra
}

var phaseIface = "eth0"

// ---------------------------------------------------------------------------
// 11/11 start everything
// ---------------------------------------------------------------------------
func phaseStart() {
	logStep("11/11 starting services")
	_, _ = sh("systemctl", "daemon-reload")
	for _, u := range []string{"nginx", "stunnel4", "xray", "ssh-ws", "openvpn-server@pulse", "openvpn-server@pulse1194"} {
		svcEnable(u)
		svcRestart(u)
	}
	for p := 7100; p <= 7900; p += 100 {
		if _, err := sh("systemctl", "restart", fmt.Sprintf("badvpn-udpgw@%d.service", p)); err != nil {
			// bash ignores these failures (|| true)
		}
	}
	// Wait for the core units rather than a flat sleep: never verify against
	// half-started services.
	for i := 0; i < 5; i++ {
		if svcActive("nginx") && svcActive("xray") {
			break
		}
		time.Sleep(time.Second)
	}
}

// ---------------------------------------------------------------------------
// extra: DNS on 53 (unbound, ACL-restricted)
// ---------------------------------------------------------------------------
func extraDNS() {
	if extListens("tcp", "53") || extListens("udp", "53") {
		ok("port 53 already reachable from outside — leaving it untouched")
		return
	}
	logStep("extra/11 DNS on 53 (unbound, ACL-restricted)")
	if _, err := sh("apt-get", "install", "-y", "-qq", "unbound"); err != nil {
		warn("unbound install failed")
	}
	os.MkdirAll("/etc/unbound/unbound.conf.d", 0755)
	mustWrite("/etc/unbound/unbound.conf.d/pulse.conf",
		strings.ReplaceAll(unboundConf, "{{IP}}", ip), 0644)
	svcEnable("unbound")
	svcRestart("unbound")
	time.Sleep(time.Second)
	if svcActive("unbound") {
		ok("unbound on %s:53 — allowed sources resolve, everyone else REFUSED", ip)
	} else {
		warn("unbound did not start — port 53 will report MISSING below")
	}
}

// ---------------------------------------------------------------------------
// extra: tunnel SSH account — dedicated login for SSH-tunnel payloads so they
// never carry root's password. Same credential as SOCKS5 / Hysteria2.
// ---------------------------------------------------------------------------
func extraTunnelUser(pass string) {
	logStep("extra: tunnel SSH account")
	if _, err := sh("id", "tunnel"); err != nil {
		if _, err := sh("useradd", "-m", "-s", "/bin/bash", "tunnel"); err != nil {
			warn("could not create the tunnel user")
		}
	}
	if _, err := shIn("tunnel:"+pass+"\n", "chpasswd"); err != nil {
		warn("could not set the tunnel password")
	}
	ok("ssh login available as user 'tunnel'")
}

// ---------------------------------------------------------------------------
// extra: WireGuard (51820/udp). The client keypair is FIXED — generated once
// and shipped in both halves (this server half + the panel's client-config
// template), which is what makes WireGuard payloads copy-free.
// ---------------------------------------------------------------------------
func extraWireguard() {
	logStep("extra: wireguard (wg0 on 51820/udp)")
	if _, err := exec.LookPath("wg"); err != nil {
		if _, err := sh("apt-get", "install", "-y", "-qq", "wireguard-tools"); err != nil {
			if _, err2 := sh("apt-get", "install", "-y", "wireguard-tools"); err2 != nil {
				die("wireguard-tools install failed")
			}
		}
	}
	os.MkdirAll("/etc/wireguard", 0755)
	repl := strings.NewReplacer(
		"{{WGPRIV}}", wgServerPriv,
		"{{WGCLIENT}}", wgClientPub,
		"{{IFACE}}", phaseIface,
	)
	mustWrite("/etc/wireguard/wg0.conf", repl.Replace(wgConf), 0600)
	svcEnable("wg-quick@wg0")
	svcRestart("wg-quick@wg0")
	if svcActive("wg-quick@wg0") {
		ok("wireguard wg0 up — endpoint %s:51820/udp", ip)
	} else {
		warn("wg-quick@wg0 not active — 51820 will report MISSING below")
	}
}

// ---------------------------------------------------------------------------
// extra: Hysteria2 (36712/udp). QUIC/UDP for the app's UDP family. TLS uses a
// self-signed cert on purpose (the app sends insecure=true when no SNI is
// set). Auth = the tunnel credential.
// ---------------------------------------------------------------------------
func extraHysteria(pass string) {
	logStep("extra: hysteria2 (36712/udp)")
	const hbin = "/usr/local/bin/hysteria"
	if st, err := os.Stat(hbin); err != nil || st.Mode()&0111 == 0 {
		url := fmt.Sprintf("https://github.com/apernet/hysteria/releases/download/app/v%s/hysteria-linux-amd64", hysteriaVer)
		var derr error
		for attempt := 0; attempt < 3; attempt++ { // curl --retry 3 --retry-delay 2
			derr = download(url, hbin, 2*time.Minute)
			if derr == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if derr != nil {
			warn("hysteria download failed — UDP family will not work on this box")
		} else {
			os.Chmod(hbin, 0755)
		}
	}
	if st, err := os.Stat(hbin); err != nil || st.Mode()&0111 == 0 {
		return
	}
	os.MkdirAll("/etc/hysteria", 0755)
	if _, err := os.Stat("/etc/hysteria/server.key"); err != nil {
		if _, err := sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
			"-keyout", "/etc/hysteria/server.key", "-out", "/etc/hysteria/server.crt",
			"-days", "3650", "-subj", "/CN=pulse-hysteria",
			"-addext", "subjectAltName=IP:"+ip); err != nil {
			warn("hysteria cert")
		}
	}
	mustWrite("/etc/hysteria/config.yaml", strings.ReplaceAll(hysteriaConf, "{{TUNNELPASS}}", pass), 0600)
	mustWrite("/etc/systemd/system/hysteria-server.service", hysteriaUnit, 0644)
	_, _ = sh("systemctl", "daemon-reload")
	svcEnable("hysteria-server")
	svcRestart("hysteria-server")
	if svcActive("hysteria-server") {
		ok("hysteria2 up — endpoint %s:36712/udp", ip)
	} else {
		warn("hysteria-server not active — 36712 will report MISSING below")
	}
}

// ---------------------------------------------------------------------------
// verify — the same port list and verdict contract as the bash installer.
// ---------------------------------------------------------------------------
func verifyListeners() {
	logStep("verifying listeners")
	fail := false
	tcp, udp := ssOut("tcp"), ssOut("udp")
	check := func(proto, port, label string) {
		out := tcp
		if proto == "udp" {
			out = udp
		}
		if portRe(port).MatchString(out) {
			ok("%s %s  %s", strings.ToUpper(proto), port, label)
		} else {
			warn("%s %s  %s MISSING", strings.ToUpper(proto), port, label)
			fail = true
		}
	}
	check("tcp", "22", "OpenSSH")
	check("tcp", "80", "nginx WS none-TLS")
	check("tcp", "81", "nginx")
	check("tcp", "443", "nginx stream SNI router")
	check("tcp", "222", "stunnel4 -> sshd")
	check("tcp", "777", "stunnel4 -> sshd")
	check("tcp", "8443", "OpenVPN tcp")
	for p := 7100; p <= 7900; p += 100 {
		check("tcp", strconv.Itoa(p), "badvpn")
	}
	check("udp", "1194", "OpenVPN udp")
	check("tcp", "1080", "SOCKS5 (xray userpass)")
	check("udp", "51820", "WireGuard")
	if st, err := os.Stat("/usr/local/bin/hysteria"); err == nil && st.Mode()&0111 != 0 {
		check("udp", "36712", "Hysteria2")
	}
	for _, p := range []string{"10001", "10002", "10003", "10004", "10011", "10012", "10013", "10014", "10021"} {
		check("tcp", p, "xray inbound")
	}
	check("tcp", "10080", "websockify (SSH over WS)")
	check("tcp", "10443", "nginx TLS backend")
	// 8080 and 53 must be reachable from OUTSIDE — check_tcp would happily
	// pass on 127.0.0.53:53 while the port stayed closed to the world.
	if extListens("tcp", "8080") {
		ok("TCP 8080  nginx alt-HTTP (WS/gRPC fallback)")
	} else {
		warn("TCP 8080  nginx alt-HTTP MISSING")
		fail = true
	}
	if extListens("tcp", "53") {
		ok("TCP 53    DNS (unbound)")
	} else {
		warn("TCP 53    DNS MISSING")
		fail = true
	}
	if extListens("udp", "53") {
		ok("UDP 53    DNS (unbound)")
	} else {
		warn("UDP 53    DNS MISSING")
		fail = true
	}

	fmt.Println()
	if !fail {
		logStep("ALL PORTS ACTIVE on %s", ip)
	} else {
		logStep("SOME PORTS MISSING — see warnings above")
	}

	fmt.Println()
	logStep("service states")
	for _, u := range []string{"nginx", "stunnel4", "xray", "ssh-ws", "openvpn-server@pulse", "openvpn-server@pulse1194"} {
		out, _ := sh("systemctl", "is-active", u)
		fmt.Printf("  %-34s %s\n", u, strings.TrimSpace(strings.ReplaceAll(out, "\n", " ")))
	}
	out, _ := sh("systemctl", "is-active", "badvpn-udpgw@7100")
	fmt.Printf("  %-34s %s\n", "badvpn instances", strings.TrimSpace(out))

	fmt.Println()
	logStep("tunnel credential (store it with the box — needed for SOCKS5 / Hysteria2 payloads):")
	fmt.Printf("  ssh + socks user : tunnel\n")
	fmt.Printf("  password         : %s\n", tunnelPassValue)
	fmt.Printf("  (xray SOCKS5 :1080 · Hysteria2 :36712 · sshd — never the root password)\n")

	if fail {
		os.Exit(1)
	}
	os.Exit(0)
}

// tunnelPassValue is filled once in run() and reused by every phase that
// embeds the credential (xray config, hysteria, ssh account, final banner) —
// exactly like bash's single TUNNEL_PASS variable.
var tunnelPassValue = ""

func run() {
	// --- preflight ---------------------------------------------------------
	if os.Geteuid() != 0 {
		die("must run as root")
	}
	if ip == "" {
		die("--ip <public-ip> is required (used for the TLS SAN)")
	}
	arch, err := sh("dpkg", "--print-architecture")
	if err != nil || strings.TrimSpace(arch) == "" {
		arch, _ = sh("uname", "-m")
	}
	arch = strings.TrimSpace(arch)
	if arch != "amd64" {
		die(fmt.Sprintf("this installer targets amd64 VPS images (got %s)", arch))
	}
	if _, err := os.Stat("/etc/os-release"); err != nil {
		die("not a Debian/Ubuntu system")
	}
	pretty := "unknown"
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				break
			}
		}
	}
	logStep("target %s on %s (%s)", ip, pretty, arch)
	os.Setenv("DEBIAN_FRONTEND", "noninteractive")

	// --- panel SSH key (idempotent; skipped in password-only runs) --------
	panelKeyBlock()

	// --- tunnel credential (stable across re-runs) ------------------------
	tunnelPassValue = tunnelPass()

	// ---11 phases + extras -------------------------------------------------
	phasePackages()
	phaseXray()
	phaseXrayConfig()
	phaseBadvpn()
	phaseCerts()
	phaseNginx()
	phaseStunnel()
	phaseSshWs()
	phaseOpenvpn()
	phaseFirewall()
	phaseStart()

	extraDNS()
	extraTunnelUser(tunnelPassValue)
	extraWireguard()
	extraHysteria(tunnelPassValue)

	// --- verify ------------------------------------------------------------
	if skipVerify {
		logStep("install finished (--skip-verify)")
		return
	}
	verifyListeners()
}

func main() {
	// Same verdict contract as the bash ERR trap: an unexpected abort must
	// still write SOME PORTS MISSING so the workflow fails fast with the
	// real reason instead of polling for the full window.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "  \033[1;31mFAIL\033[0m unexpected error: %v\n", r)
			fmt.Printf("SOME PORTS MISSING — unexpected error: %v\n", r)
			os.Exit(1)
		}
	}()

	// --- args (mirrors pulse-install.sh) -----------------------------------
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--ip":
			if i+1 >= len(args) {
				die("--ip needs a value")
			}
			i++
			ip = args[i]
		case "--pki-b64":
			if i+1 >= len(args) {
				die("--pki-b64 needs a value")
			}
			i++
			pkiB64 = args[i]
		case "--skip-verify":
			skipVerify = true
		case "-h", "--help":
			fmt.Println("pulse-go — Golang installer for the Pulse Tunnel stack")
			fmt.Println("usage: pulse-go --ip <public-ip> [--pki-b64 <base64-tar>] [--skip-verify]")
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown arg: %s\n", args[i])
			os.Exit(2)
		}
	}

	run()
}
