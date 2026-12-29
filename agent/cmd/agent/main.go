// Command agent surveys a browser profile and prints "what a thief would find" as JSON: the per-store
// counts, no names or secrets. This is the Round-3 agent's read side (3.1); plant/refresh/remove is 3.2.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"deceptrix/agent/report"
)

func main() {
	profile := flag.String("profile", "",
		"Edge profile dir (the one holding 'Login Data' and 'Network/Cookies')")
	flag.Parse()
	if *profile == "" {
		fmt.Fprintln(os.Stderr, "usage: agent -profile <edge-profile-dir>")
		os.Exit(2)
	}
	r, err := report.Survey(*profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "survey error:", err)
		os.Exit(1)
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode error:", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
}
