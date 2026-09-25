package doctor

import (
	"fmt"
	"io"
)

type Check struct {
	Name   string
	Detail string
	Hint   string
	Passed bool
}

type Report struct {
	Checks []Check
}

func (r Report) Ready() bool {
	for _, check := range r.Checks {
		if !check.Passed {
			return false
		}
	}
	return true
}

func (r Report) Render(w io.Writer) error {
	for _, check := range r.Checks {
		status := "FAIL"
		if check.Passed {
			status = "PASS"
		}
		if _, err := fmt.Fprintf(w, "%-4s %-20s %s\n", status, check.Name, check.Detail); err != nil {
			return err
		}
		if !check.Passed && check.Hint != "" {
			if _, err := fmt.Fprintf(w, "     hint: %s\n", check.Hint); err != nil {
				return err
			}
		}
	}

	status := "NOT READY"
	if r.Ready() {
		status = "READY"
	}
	_, err := fmt.Fprintf(w, "%-25s M1 %s\n", status, readinessDescription(r.Ready()))
	return err
}

func readinessDescription(ready bool) string {
	if ready {
		return "supported"
	}
	return "requirements not met"
}
