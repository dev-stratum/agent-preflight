package clean

import (
	"errors"
	"net/http"
	"net/url"
	"time"
)

func SafeFetch(rawTarget string) (int, error) {
	parsed, err := url.Parse(rawTarget)
	if err != nil {
		return 0, err
	}
	if parsed.Scheme != "https" || parsed.Host == "" {
		return 0, errors.New("HTTPS endpoint required")
	}
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(parsed.String())
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
