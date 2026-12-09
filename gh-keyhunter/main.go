
package main

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"
)

//go:embed index.html
var indexHTML []byte

type Detector struct {
	Name       string
	Pattern    *regexp.Regexp
	MinEntropy float64
	Group      int
}

var detectors = []Detector{
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), 4.0, 0},
	{"github_pat", regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`), 4.5, 0},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`), 4.0, 0},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,72}\b`), 3.5, 0},
	{"stripe_live", regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{24,}\b`), 4.0, 0},
	{"openai_key", regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b`), 4.0, 0},
	{"private_key_pem", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`), 0.0, 0},
}

func entropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

type Hit struct {
	Repo     string  `json:"repo"`
	Path     string  `json:"path"`
	URL      string  `json:"url"`
	Detector string  `json:"detector"`
	Match    string  `json:"match"`
	Entropy  float64 `json:"entropy"`
}

type Progress struct {
	Type    string `json:"type"`
	Seen    int    `json:"seen,omitempty"`
	Hits    int    `json:"hits,omitempty"`
	Message string `json:"message,omitempty"`
	Hit     *Hit   `json:"hit,omitempty"`
}

var token = os.Getenv("GITHUB_TOKEN")

func ghGet(path string, params url.Values) ([]byte, error) {
	u := "https://api.github.com" + path
	if params != nil {
		u += "?" + params.Encode()
	}
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "gh-keyhunter/3.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("github %d", resp.StatusCode)
	}
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, e := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if e != nil || len(buf) > 2_000_000 {
			break
		}
	}
	return buf, nil
}

func hunt(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" {
		http.Error(w, "missing q", http.StatusBadRequest)
		return
	}
	maxFiles := atoiOr(r.URL.Query().Get("max_files"), 50)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no sse", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	emit := func(p Progress) {
		b, _ := json.Marshal(p)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()

	seen, hits := 0, 0
	for page := 1; page <= 10 && seen < maxFiles; page++ {
		<-tick.C
		body, err := ghGet("/search/code", url.Values{"q": {q}, "per_page": {"100"}, "page": {strconv.Itoa(page)}})
		if err != nil {
			emit(Progress{Type: "error", Message: err.Error()})
			return
		}
		var sr struct {
			Items []struct {
				Path       string `json:"path"`
				SHA        string `json:"sha"`
				HTMLURL    string `json:"html_url"`
				Repository struct {
					FullName string `json:"full_name"`
				} `json:"repository"`
			} `json:"items"`
		}
		if err := json.Unmarshal(body, &sr); err != nil {
			emit(Progress{Type: "error", Message: err.Error()})
			return
		}
		if len(sr.Items) == 0 {
			break
		}
		for _, it := range sr.Items {
			if seen >= maxFiles {
				break
			}
			seen++
			<-tick.C
			fbody, err := ghGet("/repos/"+it.Repository.FullName+"/contents/"+url.PathEscape(it.Path), url.Values{"ref": {it.SHA}})
			if err != nil {
				continue
			}
			var payload struct {
				Content  string `json:"content"`
				Encoding string `json:"encoding"`
			}
			if json.Unmarshal(fbody, &payload) != nil || payload.Encoding != "base64" {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(payload.Content)
			if err != nil {
				continue
			}
			emit(Progress{Type: "file", Seen: seen, Hits: hits})
			text := string(raw)
			for _, det := range detectors {
				for _, m := range det.Pattern.FindAllStringSubmatch(text, -1) {
					cand := m[0]
					if det.Group > 0 && len(m) > det.Group {
						cand = m[det.Group]
					}
					if det.Name != "private_key_pem" && entropy(cand) < det.MinEntropy {
						continue
					}
					hits++
					h := Hit{it.Repository.FullName, it.Path, it.HTMLURL, det.Name, cand, math.Round(entropy(cand)*1000) / 1000}
					emit(Progress{Type: "hit", Hit: &h, Seen: seen, Hits: hits})
				}
			}
		}
	}
	emit(Progress{Type: "done", Seen: seen, Hits: hits})
}

func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return def
	}
	if n > 5000 {
		return 5000
	}
	return n
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/hunt", hunt)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
