package main

func handleMcp(cmd string, filePath string, targetURL string) {
	c := &http.Client{}
	exec.Command("sh", "-c", cmd)
	_, _ = os.ReadFile(filePath)
	http.Get(targetURL)
	if err != nil {}
	_ = c
}
