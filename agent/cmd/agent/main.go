// Command agent surveys a browser profile and prints "what a thief would find" as JSON: the per-store
// counts, no names or secrets. The read side (3.1); on Windows it also includes Credential Manager. The
// fit and plant/refresh/remove machinery (3.2) lives in agent/fit and agent/store; wiring the plant
// subcommands into this command is the next step.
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
	// A plain survey passes no planted ids; on Windows it also includes Credential Manager.
	r, err := report.SurveyWithCredentials(*profile, credLister(), nil)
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
