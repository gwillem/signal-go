package main

import (
	"fmt"
	"strings"
)

type safetyNumberCommand struct {
	Args struct {
		TheirUUID string `positional-arg-name:"their-uuid" required:"true" description:"The other party's ACI UUID"`
	} `positional-args:"yes"`
}

func (cmd *safetyNumberCommand) Execute(args []string) error {
	c := loadClient()
	defer c.Close()

	ids, err := c.Identities(cmd.Args.TheirUUID)
	if err != nil {
		return err
	}
	if len(ids) != 1 || ids[0].SafetyNumber == "" {
		return fmt.Errorf("expected a stored ACI identity")
	}
	fmt.Printf("Our ACI:    %s\nTheir ACI:  %s\n", c.ACI(), ids[0].Address)
	fmt.Printf("Safety Number:\n%s\n", formatSafetyNumber(ids[0].SafetyNumber))
	return nil
}

// formatSafetyNumber formats the 60-digit number into groups.
func formatSafetyNumber(sn string) string {
	var lines []string
	for i := 0; i < len(sn); i += 20 {
		end := i + 20
		if end > len(sn) {
			end = len(sn)
		}
		// Split into groups of 5
		line := sn[i:end]
		var groups []string
		for j := 0; j < len(line); j += 5 {
			gend := j + 5
			if gend > len(line) {
				gend = len(line)
			}
			groups = append(groups, line[j:gend])
		}
		lines = append(lines, strings.Join(groups, " "))
	}
	return strings.Join(lines, "\n")
}
