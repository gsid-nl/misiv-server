// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package sieve

import (
	"fmt"
	"strconv"
	"time"
)

// parseZone reads a time zone such as +0100 (RFC 5260).
func parseZone(s string) (*time.Location, bool) {
	if len(s) != 5 || s[0] != '+' && s[0] != '-' {
		return nil, false
	}
	hours, err1 := strconv.Atoi(s[1:3])
	minutes, err2 := strconv.Atoi(s[3:5])
	if err1 != nil || err2 != nil || hours > 23 || minutes > 59 {
		return nil, false
	}
	offset := hours*3600 + minutes*60
	if s[0] == '-' {
		offset = -offset
	}
	return time.FixedZone(s, offset), true
}

func zoneOf(t time.Time) string {
	_, offset := t.Zone()
	sign := '+'
	if offset < 0 {
		sign, offset = '-', -offset
	}
	return fmt.Sprintf("%c%02d%02d", sign, offset/3600, offset%3600/60)
}

// datePart gives a part of a time as RFC 5260 writes it.
func datePart(t time.Time, part string) string {
	switch part {
	case "year":
		return fmt.Sprintf("%04d", t.Year())
	case "month":
		return fmt.Sprintf("%02d", int(t.Month()))
	case "day":
		return fmt.Sprintf("%02d", t.Day())
	case "date":
		return t.Format("2006-01-02")
	case "julian":
		// Modified Julian Day: days since 1858-11-17.
		day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		return strconv.FormatInt(int64(day.Sub(time.Date(1858, 11, 17, 0, 0, 0, 0, time.UTC)).Hours()/24), 10)
	case "hour":
		return fmt.Sprintf("%02d", t.Hour())
	case "minute":
		return fmt.Sprintf("%02d", t.Minute())
	case "second":
		return fmt.Sprintf("%02d", t.Second())
	case "time":
		return t.Format("15:04:05")
	case "iso8601":
		return t.Format("2006-01-02T15:04:05") + isoZone(t)
	case "std11":
		return t.Format("Mon, 02 Jan 2006 15:04:05 ") + zoneOf(t)
	case "zone":
		return zoneOf(t)
	case "weekday":
		return strconv.Itoa(int(t.Weekday()))
	}
	return ""
}

func isoZone(t time.Time) string {
	z := zoneOf(t)
	if z == "+0000" {
		return "Z"
	}
	return z[:3] + ":" + z[3:]
}
