// SPDX-License-Identifier: MIT

package decoy

import "sort"

// A feature is a self-contained decoy family that lives in its own file and
// registers itself from init, so adding one never edits shared code. Its
// routes go through the same never-shadow-a-real-route filter as every other
// decoy and show up in Catalog; its links are advertised with the other lures.
//
// An opt-in feature is only built when Options.Enable names it. Use it for
// anything that is not a passive decoy: text addressed to the attacking agent
// (prompt injection), or anything built to hurt the client.
type feature struct {
	name   string
	optIn  bool
	routes func(d *Decoys) []*route
	links  func(d *Decoys) []Link // optional
}

var features []feature

func register(f feature) { features = append(features, f) }

// active returns the features to build, in name order so that the result
// does not depend on file names.
func (d *Decoys) active() []feature {
	var out []feature
	for _, f := range features {
		if !f.optIn || d.enabled(f.name) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// enabled reports whether Options.Enable names an opt-in feature ("all" names every one).
func (d *Decoys) enabled(name string) bool {
	for _, e := range d.opt.Enable {
		if e == name || e == "all" {
			return true
		}
	}
	return false
}

func (d *Decoys) featureRoutes() []*route {
	var rs []*route
	for _, f := range d.active() {
		rs = append(rs, f.routes(d)...)
	}
	return rs
}

func (d *Decoys) featureLinks() []Link {
	var ls []Link
	for _, f := range d.active() {
		if f.links != nil {
			ls = append(ls, f.links(d)...)
		}
	}
	return ls
}

// OptIn lists the opt-in feature names that -enable accepts besides "all".
func OptIn() []string {
	var out []string
	for _, f := range features {
		if f.optIn {
			out = append(out, f.name)
		}
	}
	sort.Strings(out)
	return out
}
