package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestADBAbstractBridgeSpeaksWireProtocolAndTunnelsHTTP(t *testing.T) {
	// Fake ADB server accepting host:transport:<serial> then localabstract:chrome_devtools_remote
	// and speaking HTTP/1.1 CDP /json/version on the tunneled stream.
	adbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer adbLn.Close()

	readADBCmd := func(r io.Reader) (string, error) {
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return "", err
		}
		n, err := strconv.ParseInt(string(hdr), 16, 32)
		if err != nil {
			return "", err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	}

	go func() {
		for {
			c, err := adbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				cmd1, err := readADBCmd(conn)
				if err != nil || cmd1 != "host:transport:localhost:51796" {
					_, _ = io.WriteString(conn, "FAIL0008bad-trsp")
					return
				}
				_, _ = io.WriteString(conn, "OKAY")

				cmd2, err := readADBCmd(conn)
				if err != nil || cmd2 != "localabstract:chrome_devtools_remote" {
					_, _ = io.WriteString(conn, "FAIL0008bad-sock")
					return
				}
				_, _ = io.WriteString(conn, "OKAY")

				// Serve one HTTP/1.1 CDP response over the raw ADB stream.
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				body := fmt.Sprintf(`{"Browser":"Chrome/134.0","Path":%q}`, req.URL.Path)
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()

	bridge, err := startADBAbstractBridge(context.Background(), adbLn.Addr().String(), "localhost:51796", "chrome_devtools_remote")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	resp, err := http.Get("http://" + bridge.Addr() + "/json/version")
	if err != nil {
		t.Fatalf("HTTP over ADB bridge failed: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"Browser":"Chrome/134.0"`) {
		t.Fatalf("unexpected tunneled response: status=%d body=%s", resp.StatusCode, string(raw))
	}
}

func TestValidateStealthBrowseURL(t *testing.T) {
	if u, err := validateStealthBrowseURL("https://plasmascan.to/"); err != nil || u != "https://plasmascan.to/" {
		t.Fatalf("valid URL failed: %q %v", u, err)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "ftp://example.com"} {
		if _, err := validateStealthBrowseURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestFinalizeAndroidStealthResultFlagsChromeErrorPages(t *testing.T) {
	r := AndroidStealthBrowseResult{
		OK:       true,
		FinalURL: "chrome-error://chromewebdata/",
		Title:    "one.plasma.to",
		Status:   0,
	}
	err := finalizeAndroidStealthResult(&r, "https://one.plasma.to/")
	if err == nil || r.OK {
		t.Fatalf("expected chrome-error page to fail, got ok=%v err=%v", r.OK, err)
	}
}
