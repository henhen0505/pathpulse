//go:build !linux

package main

import (
	"context"
	"errors"
)

// queryCensusLive is linux-only: the census is served by the linux daemon.
func queryCensusLive(context.Context, string) (censusRecord, error) {
	return censusRecord{}, errors.New("census requires linux")
}
