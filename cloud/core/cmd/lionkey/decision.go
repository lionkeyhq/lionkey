package main

import "net/http"

type keyTier int

const (
	tierNormal keyTier = iota
	tierLow
	tierStrict
)

type decision int

const (
	decideAuto decision = iota
	decideTrust15
	decideAskEach
)

type sessionCovers func(provider, action string) bool // action "read"|"write"; nil = no session

func decideProxy(tier keyTier, covers sessionCovers, provider, method string, alwaysAsk, readAuto, bodyFits bool) decision {
	if alwaysAsk || method == http.MethodDelete || method == http.MethodPut {
		return decideAskEach
	}
	if tier == tierStrict {
		return decideAskEach
	}

	isRead := method == http.MethodGet || method == http.MethodHead
	isMutating := method == http.MethodPost || method == http.MethodPatch
	if !isRead && !isMutating {
		return decideAskEach
	}

	switch tier {
	case tierLow:
		if isRead || bodyFits {
			return decideAuto
		}
		return decideAskEach
	case tierNormal:
		if isRead {
			if readAuto || (covers != nil && covers(provider, "read")) {
				return decideAuto
			}
			return decideTrust15
		}
		if covers != nil && covers(provider, "write") && bodyFits {
			return decideAuto
		}
		if bodyFits {
			return decideTrust15
		}
		return decideAskEach
	default:
		return decideAskEach
	}
}
