package vuln

import (
	"net/http"
	"os/exec"
)

func CallBad(cmd string, url string) error {
	client := http.Client{}
	_ = client.CloseIdleConnections()
	_ = exec.Command(cmd)
	_, _ = http.Get(url)
	return nil
}
