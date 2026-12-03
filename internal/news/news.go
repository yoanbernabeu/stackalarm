// Package news fetches the watched sources and turns their entries into one
// list of items, filtered by tag and date.
package news

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yoanbernabeu/stackalarm/internal/source"
)

// Item is one entry of a source.
type Item struct {
	ID        string       `json:"id"` // stable across runs, so a scheduled watch knows what it already reported
	Source    string       `json:"source"`
	Tags      []string     `json:"tags"`
	Stage     source.Stage `json:"stage"`
	Title     string       `json:"title"`
	URL       string       `json:"url,omitempty"`
	Published time.Time    `json:"published"`
	Summary   string       `json:"summary,omitempty"`
	Score     float64      `json:"score,omitempty"` // CVSS base score, for CVE databases
	Language  string       `json:"language,omitempty"`
	AlsoIn    []string     `json:"also_in,omitempty"` // other databases listing the same CVE
	// EPSS is the probability of exploitation in the next 30 days (0 to 1),
	// from FIRST, when known.
	EPSS float64 `json:"epss,omitempty"`
	// ExploitedIn names the sources reporting the CVE exploited in the wild
	// (CISA KEV, EUVD), at any date: an old flaw can be exploited today.
	ExploitedIn []string `json:"exploited_in,omitempty"`
	// PublicExploitIn names the catalogs of public exploits holding the CVE
	// (Nuclei templates, Metasploit modules): anyone can run them.
	PublicExploitIn []string   `json:"public_exploit_in,omitempty"`
	Affected        []Affected `json:"affected,omitempty"` // packages or products and their versions

	cve     string   // CVE id of a CVE database entry, used to merge duplicates
	related []string // upstream CVEs of the advisory: the lists of exploited flaws may name it by one of them
	alone   bool     // never merged with another item of its CVE: a KEV alert on a component in use
	scope   string   // with alone, the SBOM it was found in: merged only with the items of that SBOM
	dup     string   // GHSA id of an advisory without a CVE, used the same way
	rank    int      // order within its source, for the cap
}

// Affected is a package an advisory names, with the vulnerable versions and
// the first fixed one.
type Affected struct {
	Package  string `json:"package"`
	Versions string `json:"versions"`
	Fixed    string `json:"fixed,omitempty"`
	// FixUnknown tells that the record names the last affected release, not
	// the fixed one (the NVD's "<= 1.25.2"): a fix may well exist.
	FixUnknown bool `json:"fix_unknown,omitempty"`
	// InUse is the version the query gave for the package, and Status whether
	// it is in the vulnerable range: StatusAffected, StatusPossiblyAffected (a
	// branch partly in the range) or StatusNotAffected. Both are empty when no
	// version was given or the range could not be read.
	InUse  string `json:"in_use,omitempty"`
	Status string `json:"status,omitempty"`
	// Notice tells a range of a notice that is no vulnerability (RustSec's
	// unmaintained crates): InUse is in it, but there is nothing to patch.
	Notice bool `json:"notice,omitempty"`
}

// Statuses of a version in use against a vulnerable range.
const (
	StatusAffected    = "affected"
	StatusNotAffected = "not-affected"
	// StatusPossiblyAffected is a branch (node@20) of which some releases are
	// in the range and others not: the patch level in use decides.
	StatusPossiblyAffected = "possibly-affected"
)

// Failure is a source that could not be read. It is always reported: a
// silent watch tool is worse than a noisy one.
type Failure struct {
	Source string `json:"source"`
	Error  string `json:"error"`
}

// Truncation tells that a source had more entries than shown.
type Truncation struct {
	Source  string `json:"source"`
	Dropped int    `json:"dropped"` // the entries ranked last, left out
	// Packages names the packages in use that lost flaws to the cap, each with
	// the release fixing all of its flaws listed or not: updating to the fix of
	// the flaws shown could fall short.
	Packages []string `json:"packages,omitempty"`
}

// Result is the outcome of a fetch.
type Result struct {
	Items     []Item       `json:"items"`
	Failures  []Failure    `json:"failures"`
	Truncated []Truncation `json:"truncated"`
	// NotSearched lists the words left out of the CVE database searches,
	// beyond MaxTerms: like a failure, a gap in the watch is always reported.
	NotSearched []string `json:"not_searched"`
	// Short lists the feeds whose oldest entry is newer than the start of the
	// period: they keep few entries, so older news may be missing.
	Short []Coverage `json:"short"`
	// Exploited tells, for each tag given with its version, what the KEV
	// catalog holds for it and how much hits the version.
	Exploited []ExploitedCheck `json:"exploited_checks,omitempty"`
}

// Coverage tells how far back a feed reaches.
type Coverage struct {
	Source string    `json:"source"`
	Since  time.Time `json:"since"` // its oldest entry
}

// MaxPerSource keeps the output readable for a person or an agent: a CVE
// database can return hundreds of records for a common word.
const MaxPerSource = 30

// MaxOSVPerSource is the cap of an OSV source asked about packages: these are
// the known flaws of the versions the project locks, each one an update to
// make, not news to skim.
const MaxOSVPerSource = 100

// caps gives the sources whose cap is not MaxPerSource.
//
// What reads like an audit of the versions in use gets the larger cap: the
// package databases asked about packages, the NVD records of the releases in
// use, and the repository advisories of a product given with its version.
func caps(sources []source.Source, q Query) map[string]int {
	out := map[string]int{NVDVersionsSource: MaxOSVPerSource}
	packages := len(allPackages(q)) > 0 || len(q.Components) > 0
	for _, s := range sources {
		if _, version := versionOfSource(s, q); s.Type.IsPackageDatabase() && packages || s.Type == source.TypeGitHubAdvisories && version != "" {
			out[s.ID] = MaxOSVPerSource
		}
	}
	return out
}

// Query selects what to fetch.
type Query struct {
	Tags     []string // empty: every source
	Keywords []string // extra words that select entries of general sources
	// Order lists the tags and keywords in the order they were given, mixed:
	// the CVE databases are searched for the first MaxTerms of them. Empty:
	// the tags, then the keywords.
	Order []string
	Since time.Time // entries published before are dropped
	// Packages narrow the GitHub Advisory Database sources to these package
	// names (the agent reads them from the lockfile). Empty: the whole ecosystem.
	Packages []string
	// PackagesIn holds the packages given with an ecosystem (pip:redis@4.5.1),
	// by ecosystem as normalEcosystem writes it: only that ecosystem's sources
	// read them. The packages without one are in Packages and not here.
	PackagesIn map[string][]string
	// Versions gives the version in use of a tag (php: 8.3.20). It never
	// filters: the ranges of the CVE records are compared with it.
	Versions map[string]string
	// Components are the packages of an SBOM: each names its ecosystem, and
	// the OSV sources of those ecosystems are read whatever the tags.
	Components []Component
	// ComponentsOnly reads nothing but the OSV sources of the components and
	// the lists that mark their CVEs exploited: a run on an SBOM alone.
	ComponentsOnly bool
}

// Fetcher reads sources over HTTP, with a small on-disk cache.
type Fetcher struct {
	Client      *http.Client
	UserAgent   string
	GitHubToken string        // optional, raises the GitHub API rate limit
	GitHubAPI   string        // https://api.github.com unless a test changes it
	NVDAPIKey   string        // optional, raises the NVD API rate limit
	EPSSAPI     string        // FIRST EPSS API, completing the scores of CVE records; empty skips it
	EOLAPI      string        // endoflife.date API, for the support status of components
	OSVAPI      string        // OSV.dev API, for the vulnerabilities of the package versions in use; empty skips it
	CVEAPI      string        // CVE Program API, for the record of one CVE
	NVDDelay    time.Duration // pause between two NVD requests (the API allows 5 per 30 s without key)
	EUVDDelay   time.Duration // pause between two EUVD search requests, which answer HTTP 429 to bursts
	RetryDelay  time.Duration // pause before trying an NVD request again, doubled the second time
	CacheDir    string        // empty disables the cache
	CacheTTL    time.Duration // how long a cached response is reused
	FailureTTL  time.Duration // how long a source found unreachable is reported down without being tried again; 0 always tries
	Search      source.Search // how tags become CVE database search terms
	Now         func() time.Time

	github chan struct{} // bounds the GitHub requests in flight
	// nvdRejected is set when the NVD refuses NVD_API_KEY: the requests then go
	// without it. A pointer, so the copies of a Fetcher share it.
	nvdRejected *atomic.Bool
	// The pauses between two requests to the NVD and the EUVD, kept from one
	// Fetch to the next: a program that fetches tag after tag stays in the limits.
	nvdGate, euvdGate *gate
	// noProduct holds the words given with a release that have no NVD product:
	// their records were not compared. Set by nvdKnown, read once it is done.
	noProduct map[string]bool
}

// GitHubConcurrency bounds the GitHub requests in flight: beyond, its
// secondary rate limit answers HTTP 403, even with a token.
const GitHubConcurrency = 16

// Fetch reads the sources selected by q, in parallel.
func (f *Fetcher) Fetch(ctx context.Context, sources []source.Source, q Query) (res Result) {
	given := q.Versions
	q.Versions = releasesOf(q.Versions)
	defer func() { restoreVersions(&res, given, q.Versions) }()
	selected := selectSources(sources, q.Tags)
	if len(q.Tags) == 0 && len(q.Keywords) > 0 {
		// Keywords alone search the general sources: no technology was named,
		// and every source of every technology would bury them.
		selected = slices.DeleteFunc(slices.Clone(sources), func(s source.Source) bool { return !s.IsGeneral() })
	}
	if q.ComponentsOnly {
		selected = nil
	}
	for _, s := range sources {
		marks := s.Type == source.TypeKEV || s.Type == source.TypeEUVD && s.Stage == source.StageAlert || s.Type.IsExploitCatalog()
		inSBOM := slices.ContainsFunc(q.Components, func(c Component) bool {
			switch s.Type {
			case source.TypeOSV:
				return inEcosystem(c.Ecosystem, s.Ecosystem)
			case source.TypePackagist:
				return c.Ecosystem == "Packagist"
			case source.TypeRubySec:
				return c.Ecosystem == "RubyGems"
			}
			return false
		})
		if (inSBOM || marks && q.ComponentsOnly) && !slices.ContainsFunc(selected, func(o source.Source) bool { return o.ID == s.ID }) {
			selected = append(selected, s)
		}
	}
	f.github = make(chan struct{}, GitHubConcurrency)
	if f.nvdRejected == nil {
		f.nvdRejected = new(atomic.Bool)
	}
	terms, left := searchTerms(q, f.Search)
	matched := matchTerms(q, f.Search)
	words := matchers(matched)
	precise := f.preciseTerms(q, matched)
	if f.nvdGate == nil {
		f.nvdGate, f.euvdGate = &gate{delay: f.NVDDelay}, &gate{delay: f.EUVDDelay}
	}
	nvd, euvd := f.nvdGate, f.euvdGate
	exploited := map[string][]string{} // CVE: the sources reporting it exploited
	exploits := map[string][]string{}  // CVE: the catalogs holding a public exploit
	var (
		kevSource  source.Source
		kevCatalog []entry // the whole catalog, whatever the dates: searched for the versions in use
	)

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	res = Result{Items: []Item{}, Failures: []Failure{}, Truncated: []Truncation{}, NotSearched: []string{}, Short: []Coverage{}}
	if slices.ContainsFunc(selected, func(s source.Source) bool { return s.Type.IsSearch() }) {
		res.NotSearched = append(res.NotSearched, left...)
	}
	// The KEV flaws of the products given with a version, alongside the sources.
	var (
		kevNVD     map[string]map[string][]Affected
		nvdRecords map[string][]entry
		kevFailed  map[string]bool
		kevErr     error
		kevDone    = make(chan struct{})
	)
	go func() {
		defer close(kevDone)
		if !q.ComponentsOnly && len(q.Versions) > 0 && slices.ContainsFunc(selected, func(s source.Source) bool { return s.Type == source.TypeKEV }) {
			kevNVD, nvdRecords, kevFailed, kevErr = f.nvdKnown(ctx, selected, q, nvd)
		}
	}()
	for _, s := range selected {
		if s.Type.IsSearch() && len(terms.words) == 0 && (s.Type != source.TypeNVD || len(terms.cpes) == 0) {
			continue // nothing to search for
		}
		wg.Go(func() {
			entries, err := f.read(ctx, s, terms, q, nvd, euvd)
			mu.Lock()
			defer mu.Unlock()
			if err != nil { // a search may fail for one word and succeed for others
				res.Failures = append(res.Failures, Failure{Source: s.ID, Error: err.Error()})
			}
			if oldest := oldestEntry(entries); s.Type == source.TypeFeed && err == nil && oldest.After(q.Since) {
				res.Short = append(res.Short, Coverage{Source: s.ID, Since: oldest})
			}
			if s.Type == source.TypeKEV {
				kevSource, kevCatalog = s, slices.Clone(entries)
			}
			for _, e := range entries { // the whole catalog, before the date and word filters
				if e.Exploit {
					if c := cveID.FindString(e.Title); c != "" && !slices.Contains(exploits[c], s.ID) {
						exploits[c] = append(exploits[c], s.ID)
					}
				}
				if exploitedTitle.MatchString(e.Title) {
					if c := cveID.FindString(e.Title); c != "" && !slices.Contains(exploited[c], s.ID) {
						exploited[c] = append(exploited[c], s.ID)
					}
				}
			}
			entries = slices.DeleteFunc(entries, func(e entry) bool {
				if q.ComponentsOnly && !s.Type.IsPackageDatabase() {
					return true // read for its marks only
				}
				if e.Published.IsZero() || !e.Current && e.Published.Before(q.Since) {
					return true
				}
				if s.Type.IsSearch() { // the databases match loosely ("node.js" finds kernel "node"): check the whole term
					if e.Exact {
						return false // found by product, not by word
					}
					text := matchText(e)
					for i, re := range words {
						if !re.MatchString(text) {
							continue
						}
						// A tag with a version and a product of the dictionary keeps
						// the NVD records of its product, and the fresh ones not yet
						// tied to any: the others only share its name ("php" in a
						// WordPress plugin). The EUVD names no product: the NVD covers it.
						names, ok := precise[matched[i]]
						if !ok || s.Type == source.TypeNVD && (names == nil || len(e.Affected) == 0 || slices.ContainsFunc(e.Affected, func(a Affected) bool { return slices.Contains(names, normalName(a.Package)) })) {
							return false
						}
					}
					return true
				}
				return !keep(s, e, words)
			})
			if s.Type == source.TypeNVD && len(precise) > 0 {
				entries = f.freshOfProducts(ctx, entries, q, precise, matched, words)
			}
			products := s.Type.IsSearch() || s.Type == source.TypeNVDProduct || s.Type == source.TypeFeed
			for i := range entries {
				entries[i].Affected = annotate(entries[i].Affected, q, products)
			}
			slices.SortStableFunc(entries, func(a, b entry) int {
				// What a version in use proves, then the records of a watched
				// product, come before those that only mention a word.
				if c := cmp.Compare(relevance(a, q), relevance(b, q)); c != 0 {
					return c
				}
				if s.Type.IsPackageDatabase() { // what an update fixes today, before what has no fix yet
					if c := cmp.Compare(fixable(b), fixable(a)); c != 0 {
						return c
					}
				}
				if s.Type.IsSearch() || s.Type == source.TypeNVDProduct || s.Type == source.TypeGitHubAdvisoryDatabase || s.Type.IsPackageDatabase() || s.Type == source.TypeGitHubAdvisories { // most severe first, so the cap drops the minor ones
					pkg := s.Type.IsPackageDatabase() || s.Type == source.TypeGitHubAdvisoryDatabase || s.Type == source.TypeGitHubAdvisories
					if c := cmp.Compare(priority(b, pkg), priority(a, pkg)); c != 0 {
						return c
					}
				}
				return b.Published.Compare(a.Published)
			})
			if s.Type.IsPackageDatabase() {
				entries = inTurns(entries, isDistribution(s.Ecosystem))
			}
			for rank, e := range entries {
				stage := cmp.Or(e.Stage, s.Stage)
				if stage == source.StageHeadsUp && releasedTitle.MatchString(e.Title) {
					stage = source.StageRelease // a heads-up feed also announces the release itself
				}
				item := Item{
					Source: s.ID, Tags: s.Tags, Stage: stage, Title: e.Title, URL: absolute(s.URL, e.URL),
					Published: e.Published, Summary: e.Summary, Score: e.Score, Language: s.Language, EPSS: e.EPSS, Affected: e.Affected,
					related: e.Related, alone: e.Alone, scope: e.Scope,
				}
				if mergeable(s.Type) || s.Type == source.TypeEUVD && s.Stage == source.StageAdvisory ||
					s.Type == source.TypeFeed && s.Stage == source.StageAdvisory && len(cveID.FindAllString(e.Title, -1)) == 1 {
					// A vendor's advisory feed naming one CVE is the same flaw as its
					// database records: one line, the others listed under "also in".
					item.cve = titleCVE(e.Title)
					item.dup = advisoryGHSA(e)
				}
				item.ID = itemID(item)
				item.rank = rank
				res.Items = append(res.Items, item)
			}
		})
	}
	wg.Wait()
	<-kevDone
	if kevErr != nil {
		res.Failures = append(res.Failures, Failure{Source: "nvd-versions", Error: "the flaws exploited or exploitable on the versions given may be missing: " + kevErr.Error()})
	}
	if !q.ComponentsOnly {
		found, checks := f.kevInUse(ctx, kevSource, kevCatalog, q, sources, nvd, kevNVD, res.Items)
		for i := range checks {
			if kevFailed[checks[i].Tag] {
				checks[i].Incomplete = true
			}
			checks[i].NoProduct = f.noProduct[checks[i].Tag]
		}
		res.Items, res.Exploited = append(res.Items, found...), checks
		if i := slices.IndexFunc(selected, func(s source.Source) bool { return s.Type == source.TypeNVD }); i >= 0 {
			res.Items = append(res.Items, knownInUse(nvdRecords, q, exploits, exploited, selected[i])...)
		}
	}
	slices.SortFunc(res.Items, func(a, b Item) int {
		return cmp.Or(b.Published.Compare(a.Published), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Title, b.Title))
	})
	for i, it := range res.Items {
		var lists, catalogs []string
		for _, c := range append([]string{it.cve}, it.related...) {
			if c == "" {
				continue
			}
			for _, s := range exploited[c] {
				if !slices.Contains(lists, s) {
					lists = append(lists, s)
				}
			}
			for _, s := range exploits[c] {
				if !slices.Contains(catalogs, s) {
					catalogs = append(catalogs, s)
				}
			}
		}
		if len(lists) > 0 {
			res.Items[i].ExploitedIn = slices.Sorted(slices.Values(lists))
			res.Items[i].rank -= 1 << 20 // kept first under the cap
		}
		if len(catalogs) > 0 {
			res.Items[i].PublicExploitIn = slices.Sorted(slices.Values(catalogs))
			res.Items[i].rank -= 1 << 19 // then the ones anyone can exploit
		}
	}
	if f.nvdKeyRejected() {
		res.Failures = append(res.Failures, Failure{Source: "nvd-api-key", Error: NVDKeyRejected})
	}
	res.Items, res.Truncated = mergeAndCap(res.Items, caps(selected, q))
	if err := f.addEPSS(ctx, res.Items); err != nil {
		res.Failures = append(res.Failures, Failure{Source: "epss", Error: err.Error()})
	}
	slices.SortStableFunc(res.Items, func(a, b Item) int { return b.Published.Compare(a.Published) }) // a merged CVE carries the date of the entry kept
	if res.Items == nil {
		res.Items = []Item{}
	}
	slices.SortFunc(res.Failures, func(a, b Failure) int { return cmp.Compare(a.Source, b.Source) })
	if res.Truncated == nil {
		res.Truncated = []Truncation{}
	}
	slices.SortFunc(res.Truncated, func(a, b Truncation) int { return cmp.Compare(a.Source, b.Source) })
	slices.SortFunc(res.Short, func(a, b Coverage) int { return cmp.Compare(a.Source, b.Source) })
	return res
}

var (
	exploitedTitle = regexp.MustCompile(`(?i)\bexploited in the wild\b`)
	releasedTitle  = regexp.MustCompile(`(?i)\breleased\b`)
	cveID          = regexp.MustCompile(`CVE-\d{4}-\d+`)
	ghsaID         = regexp.MustCompile(`GHSA(-[23456789cfghjmpqrvwx]{4}){3}`)
)

// inTurns orders sorted OSV entries package by package, in turns: the most
// severe flaw of each package, then the second of each, and so on. The cap of
// a source then drops the minor flaws of the most exposed packages, never a
// whole package: a lockfile with one package holding forty advisories would
// otherwise hide every other package.
//
// Turns are taken tier by tier: the high and critical flaws of every package
// before the moderate ones, those before the low ones; what a distribution
// rates harmless, or a notice that is no flaw (a crate unmaintained), after
// every real flaw; for the system packages of an image, which carry hundreds
// of flaws no release fixes yet, what an update fixes today before those.
func inTurns(entries []entry, distribution bool) []entry {
	tier := func(e entry) int {
		if e.Rank > 0 && e.Rank < 1 {
			return 6
		}
		t := 2 // severity first: every high flaw before any low one
		switch p := priority(e, true); {
		case p >= 7:
			t = 0
		case p >= 4:
			t = 1
		}
		if distribution && fixable(e) == 0 {
			t += 3
		}
		return t
	}
	var out []entry
	for t := range 7 {
		var group []entry
		for _, e := range entries {
			if tier(e) == t {
				group = append(group, e)
			}
		}
		out = append(out, turns(group)...)
	}
	return out
}

func turns(entries []entry) []entry {
	var (
		order []string
		lists = map[string][]entry{}
	)
	for _, e := range entries {
		key := ""
		for _, a := range e.Affected {
			if key == "" || a.Status == StatusAffected {
				key = a.Package
			}
			if a.Status == StatusAffected {
				break
			}
		}
		if _, seen := lists[key]; !seen {
			order = append(order, key)
		}
		lists[key] = append(lists[key], e)
	}
	out := make([]entry, 0, len(entries))
	for turn := 0; len(out) < len(entries); turn++ {
		for _, key := range order {
			if turn < len(lists[key]) {
				out = append(out, lists[key][turn])
			}
		}
	}
	return out
}

// restoreVersions writes back the versions as they were given (16.11, not
// the 16.11.0 compared).
func restoreVersions(res *Result, given, compared map[string]string) {
	back := map[string]string{}
	for tag, v := range compared {
		if given[tag] != v {
			back[v] = given[tag]
		}
	}
	if len(back) == 0 {
		return
	}
	for i := range res.Items {
		for j, a := range res.Items[i].Affected {
			if v, ok := back[a.InUse]; ok {
				res.Items[i].Affected[j].InUse = v
			}
		}
	}
	for i, c := range res.Exploited {
		if v, ok := back[c.Version]; ok {
			res.Exploited[i].Version = v
		}
	}
	for i, t := range res.Truncated {
		for j, p := range t.Packages {
			for norm, v := range back {
				res.Truncated[i].Packages[j] = strings.Replace(p, "@"+norm+" ", "@"+v+" ", 1)
			}
		}
	}
}

// twoPartReleases are the products whose releases have two parts since a
// major version: PostgreSQL 16.11 is a release, not a branch.
var twoPartReleases = map[string]int{"postgresql": 10, "postgres": 10}

// releasesOf writes the two-part releases of those products with three parts
// (16.11 as 16.11.0), so they are compared as releases.
func releasesOf(versions map[string]string) map[string]string {
	out := map[string]string{}
	for tag, v := range versions {
		out[tag] = v
		if since, ok := twoPartReleases[tag]; ok && isBranch(v) && strings.Count(v, ".") == 1 {
			if major, err := strconv.Atoi(strings.TrimPrefix(v[:strings.Index(v, ".")], "v")); err == nil && major >= since {
				out[tag] = v + ".0"
			}
		}
	}
	return out
}

// goToolchain adds the Go release in use, from the go tag or the stdlib
// package, as both packages OSV files its flaws under: stdlib (the standard
// library, in every binary) and toolchain (cmd/go, cgo, the linker, which
// run at build time).
func goToolchain(packages []string, tagVersion string) []string {
	version := strings.TrimPrefix(tagVersion, "go")
	for _, p := range packages {
		if packageName(p) == "stdlib" || packageName(p) == "toolchain" {
			version = cmp.Or(strings.TrimPrefix(strings.TrimPrefix(p, packageName(p)+"@"), "go"), version)
		}
	}
	if version == "" || isBranch(version) { // go@1.25: no release to ask about
		return packages
	}
	out := slices.Clone(packages)
	for _, name := range []string{"stdlib", "toolchain"} {
		if !slices.ContainsFunc(out, func(p string) bool { return packageName(p) == name }) {
			out = append(out, name+"@"+version)
		}
	}
	return out
}

// ghsaAffectsLength bounds the packages of one GitHub Advisory Database
// request, written in its URL.
const ghsaAffectsLength = 3000

// urlBatches splits values into batches whose comma-joined length stays
// under limit, in their order.
func urlBatches(values []string, limit int) [][]string {
	var (
		out  [][]string
		cur  []string
		size int
	)
	for _, v := range values {
		if len(cur) > 0 && size+len(v)+1 > limit {
			out, cur, size = append(out, cur), nil, 0
		}
		cur, size = append(cur, v), size+len(v)+1
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// allPackages gives every package given, with an ecosystem or not.
func allPackages(q Query) []string {
	out := slices.Clone(q.Packages)
	for _, e := range slices.Sorted(maps.Keys(q.PackagesIn)) {
		out = append(out, q.PackagesIn[e]...)
	}
	return out
}

// versionOfSource gives the first tag of a source given with a version.
func versionOfSource(s source.Source, q Query) (tag, version string) {
	for _, t := range s.Tags {
		if v := q.Versions[t]; v != "" {
			return t, v
		}
	}
	return "", ""
}

// packagesFor gives the packages a source of an ecosystem reads: those given
// without an ecosystem, and those given with this one.
func packagesFor(q Query, ecosystem string) []string {
	return append(slices.Clone(q.Packages), q.PackagesIn[NormalEcosystem(ecosystem)]...)
}

// normalEcosystem writes the names of an ecosystem one way, those of the
// GitHub Advisory Database: PyPI and python are pip, Packagist is composer.
func NormalEcosystem(e string) string {
	e = strings.ToLower(strings.TrimSpace(e))
	if n, ok := ecosystemNames[e]; ok {
		return n
	}
	return e
}

var ecosystemNames = map[string]string{
	"pypi": "pip", "packagist": "composer", "gem": "rubygems", "gems": "rubygems", "crates.io": "rust", "cargo": "rust",
	"golang": "go", "github actions": "actions", "github-actions": "actions", "hex": "erlang", "swifturl": "swift",
}

// withComponents adds to the packages given the components of an SBOM in one
// ecosystem, as name@version.
func withComponents(packages []string, components []Component, ecosystem string) []string {
	out := slices.Clone(packages)
	for _, c := range components {
		if p := c.Name + "@" + c.Version; c.Ecosystem == ecosystem && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// titleCVE gives the CVE a title is about: the one it starts with (a KEV
// alert), otherwise the last one, the id written at its end. A title can
// name another CVE before its own ("incomplete fix for CVE-2024-45411
// (CVE-2026-46638)"), and taking that one merged two flaws into one.
func titleCVE(title string) string {
	ids := cveID.FindAllString(title, -1)
	switch {
	case len(ids) == 0:
		return ""
	case strings.HasPrefix(title, ids[0]):
		return ids[0]
	}
	return ids[len(ids)-1]
}

// advisoryGHSA gives the GHSA id an entry is about: the one of its link, or
// the last one of its title. A title can name an earlier advisory first
// ("incomplete fix of GHSA-jjxg-p3v6-52ww"), and taking that one merged two
// advisories into one.
func advisoryGHSA(e entry) string {
	if id := ghsaID.FindString(e.URL); id != "" {
		return id
	}
	ids := ghsaID.FindAllString(e.Title, -1)
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}

// mergeable tells whether the entries of a source are vulnerability records
// that other databases may repeat. Alerts (KEV, exploited lists) and feeds are
// never merged: their own wording carries information.
func mergeable(t source.Type) bool {
	switch t {
	case source.TypeNVD, source.TypeNVDProduct, source.TypeEUVDSearch, source.TypeGitHubAdvisories, source.TypeGitHubAdvisoryDatabase, source.TypeOSV, source.TypePackagist, source.TypeRubySec:
		return true
	}
	return false
}

// oldestEntry returns the date of the oldest dated entry, or zero.
func oldestEntry(entries []entry) time.Time {
	var oldest time.Time
	for _, e := range entries {
		if !e.Published.IsZero() && (oldest.IsZero() || e.Published.Before(oldest)) {
			oldest = e.Published
		}
	}
	return oldest
}

// epssBatch is the number of CVEs the EPSS API answers in one request.
const epssBatch = 100

// addEPSS completes the CVE records lacking an EPSS, from the FIRST API.
func (f *Fetcher) addEPSS(ctx context.Context, items []Item) error {
	if f.EPSSAPI == "" {
		return nil
	}
	// An advisory without a CVE of its own is scored by its upstream CVE.
	scored := func(it Item) string {
		if it.cve == "" && len(it.related) > 0 {
			return it.related[0]
		}
		return it.cve
	}
	var cves []string
	for _, it := range items {
		if c := scored(it); c != "" && it.EPSS == 0 {
			cves = append(cves, c)
		}
	}
	slices.Sort(cves) // a stable URL, for the cache
	cves = slices.Compact(cves)
	scores := map[string]float64{}
	for batch := range slices.Chunk(cves, epssBatch) {
		data, _, err := f.get(ctx, f.EPSSAPI+"?cve="+strings.Join(batch, ","), "")
		if err != nil {
			return err
		}
		var r struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("unexpected EPSS response: %w", err)
		}
		for _, d := range r.Data {
			var p float64
			fmt.Sscan(d.EPSS, &p)
			scores[d.CVE] = p
		}
	}
	for i := range items {
		if items[i].EPSS == 0 {
			items[i].EPSS = scores[scored(items[i])]
		}
	}
	return nil
}

// fixable is 1 when a fixed version exists for a range the version in use is in.
func fixable(e entry) int {
	for _, a := range e.Affected {
		if a.Status == StatusAffected && a.Fixed != "" {
			return 1
		}
	}
	return 0
}

// statusOrder puts the ranges that hold a version in use first, and those
// that do not last.
func statusOrder(status string) int {
	switch status {
	case StatusAffected:
		return 0
	case StatusPossiblyAffected:
		return 1
	case StatusNotAffected:
		return 3
	}
	return 2
}

// relevance orders the entries of one source: 0 when a version in use is in
// a vulnerable range, 1 when the entry is the record of a watched product or
// package, 2 otherwise.
func relevance(e entry, q Query) int {
	r := 2
	if e.Exact {
		r = 1
	}
	for _, a := range e.Affected {
		switch {
		case a.Status == StatusAffected, a.Status == StatusPossiblyAffected:
			return 0
		case slices.Contains(q.Tags, strings.ToLower(a.Package)), slices.ContainsFunc(q.Packages, func(p string) bool { return packageName(p) == a.Package }):
			r = 1
		}
	}
	return r
}

// annotate compares each range with the version in use, when the query gives
// one (a package with its version, or the version of a tag), then puts the
// ranges that matter first.
//
// products tells that the ranges name products (the NVD, the CVE Program),
// not packages: only the versions of the tags count then. The MongoDB server
// and its Node.js driver both go by "mongodb", with versions of their own.
func annotate(affected []Affected, q Query, products bool) []Affected {
	for i, a := range affected {
		if a.Status != "" || a.Notice {
			continue // the source already told
		}
		version := q.Versions[strings.ToLower(a.Package)]
		for _, p := range allPackages(q) {
			if !products && packageName(p) == a.Package {
				_, version, _ = strings.Cut(strings.TrimPrefix(p, a.Package), "@")
			}
		}
		if status, ok := statusOf(version, a); ok {
			affected[i].InUse, affected[i].Status = version, status
		}
	}
	branchwise(affected)
	watched := allPackages(q)
	for name, version := range q.Versions {
		watched = append(watched, name+"@"+version)
	}
	return watchedFirst(affected, watched)
}

// lockedVersions gives the versions of a package among those given.
func lockedVersions(pkg string, given []string) []string {
	var out []string
	for _, p := range given {
		if name := packageName(p); name != p && strings.EqualFold(name, pkg) {
			out = append(out, strings.TrimPrefix(p, name+"@"))
		}
	}
	return out
}

// unlisted tells that a package of a repository advisory is a component the
// lockfile given does not hold: symfony/mime when other symfony/ packages are
// given, but not it. Its range then says nothing of the project.
func unlisted(pkg string, given []string) bool {
	owner, _, ok := strings.Cut(pkg, "/")
	if !ok || len(given) == 0 {
		return false
	}
	sameOwner := false
	for _, p := range given {
		name := packageName(p)
		if strings.EqualFold(name, pkg) {
			return false
		}
		if o, _, ok := strings.Cut(name, "/"); ok && strings.EqualFold(o, owner) {
			sameOwner = true
		}
	}
	return sameOwner
}

// branchwise reads the ranges an advisory gives branch by branch for one
// package ("< 8.3.32", "< 8.4.21", "< 8.5.6"): the range ending on the branch
// of the version in use decides, and the ranges of the other branches no
// longer mark it. 8.4.27 is fixed by 8.4.21, whatever "< 8.5.6" says.
func branchwise(affected []Affected) {
	upper := func(rng string) string { // the release an upper bound names
		for _, c := range strings.Split(rng, ",") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(c), "<"); ok {
				return strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(v, "=")), "v")
			}
		}
		return ""
	}
	for i, a := range affected {
		if a.Status != StatusAffected || isBranch(a.InUse) {
			continue
		}
		if b := upper(a.Versions); b == "" || branchOfRelease(b) == branchOfRelease(a.InUse) {
			continue
		}
		if slices.ContainsFunc(affected, func(o Affected) bool {
			b := upper(o.Versions)
			return o.Status == StatusNotAffected && o.InUse == a.InUse && normalName(o.Package) == normalName(a.Package) &&
				b != "" && branchOfRelease(b) == branchOfRelease(a.InUse)
		}) {
			affected[i].Status = StatusNotAffected
		}
	}
}

// watchedFirst puts the packages the query names first, and among them the
// range that holds the version given, so a short display shows the one that
// matters: an advisory can name a dozen packages or ranges.
func watchedFirst(affected []Affected, packages []string) []Affected {
	order := func(a Affected) int {
		for _, p := range packages {
			if packageName(p) != a.Package && packageName(p) != strings.ToLower(a.Package) {
				continue
			}
			if a.Status == StatusAffected {
				return 0
			}
			_, version, _ := strings.Cut(strings.TrimPrefix(p, a.Package), "@") // empty without a version
			status, ok := statusOf(version, a)
			switch {
			case status == StatusAffected, status == StatusPossiblyAffected:
				return 0
			case !ok:
				return 1
			}
			return 2
		}
		return 3
	}
	slices.SortStableFunc(affected, func(a, b Affected) int { return cmp.Compare(order(a), order(b)) })
	return affected
}

// packageName drops the version of "name@1.2.3", keeping the scope of
// "@scope/name@1.2.3".
func packageName(p string) string {
	if i := strings.LastIndex(p, "@"); i > 0 {
		return p[:i]
	}
	return p
}

// mergeAndCap keeps one entry per CVE across the vulnerability databases
// (GitHub advisories, NVD, EUVD), noting where else it appears, and at most
// MaxPerSource entries per source, in the order of the source (the most
// severe first for CVE databases). A merged CVE takes one place, in the
// source that ranks it highest, or in another listing it when that source
// is full: a CVE is dropped only when no source has room for it.
func mergeAndCap(items []Item, caps map[string]int) ([]Item, []Truncation) {
	limit := func(src string) int {
		if n, ok := caps[src]; ok {
			return n
		}
		return MaxPerSource
	}
	// Items sharing a CVE or a GHSA id are one flaw: a GHSA filed under two
	// CVEs by two databases, a RubySec record named by its GHSA. An item kept
	// alone (a KEV alert) is merged with nothing; one of an image only with the
	// items of that image.
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			parent[x] = find(p)
			return parent[x]
		}
		parent[x] = x
		return x
	}
	ids := func(i int) []string {
		it := items[i]
		if it.alone && it.scope == "" {
			return nil
		}
		var out []string
		for _, k := range []string{it.cve, it.dup} {
			if k != "" {
				out = append(out, it.scope+"|"+k)
			}
		}
		return out
	}
	for i := range items {
		if ks := ids(i); len(ks) > 1 {
			parent[find(ks[1])] = find(ks[0])
		}
	}
	key := func(i int) string {
		if ks := ids(i); len(ks) > 0 {
			return find(ks[0])
		}
		return fmt.Sprint("#", i)
	}
	var (
		keys    []string             // in the order of items
		holders = map[string][]int{} // the items sharing a key, in the order of items
		owner   = map[string]int{}
		count   = map[string]int{} // keys owned, per source
	)
	for i := range items {
		k := key(i)
		if _, seen := holders[k]; !seen {
			keys = append(keys, k)
			owner[k] = i
		} else if items[i].rank < items[owner[k]].rank {
			owner[k] = i
		}
		holders[k] = append(holders[k], i)
	}
	for _, k := range keys {
		count[items[owner[k]].Source]++
	}
	// Move shared CVEs out of the full sources, the least ranked first.
	byRank := slices.Clone(keys)
	slices.SortStableFunc(byRank, func(a, b string) int { return cmp.Compare(items[owner[b]].rank, items[owner[a]].rank) })
	for _, k := range byRank {
		src := items[owner[k]].Source
		if count[src] <= limit(src) {
			continue
		}
		for _, h := range holders[k] {
			if other := items[h].Source; other != src && count[other] < limit(other) {
				owner[k] = h
				count[src]--
				count[other]++
				break
			}
		}
	}
	// Keep the best ranked keys of each source.
	owned := map[string][]string{}
	for _, k := range keys {
		owned[items[owner[k]].Source] = append(owned[items[owner[k]].Source], k)
	}
	var (
		dropped   = map[string]bool{}
		truncated []Truncation
	)
	for src, ks := range owned {
		if len(ks) <= limit(src) {
			continue
		}
		slices.SortStableFunc(ks, func(a, b string) int { return cmp.Compare(items[owner[a]].rank, items[owner[b]].rank) })
		for _, k := range ks[limit(src):] {
			dropped[k] = true
		}
		truncated = append(truncated, Truncation{Source: src, Dropped: len(ks) - limit(src), Packages: lostPackages(items, owner, ks, limit(src))})
	}
	var out []Item
	for _, k := range keys {
		if dropped[k] {
			continue
		}
		it := items[owner[k]]
		for _, h := range holders[k] {
			if s := items[h].Source; s != it.Source && !slices.Contains(it.AlsoIn, s) {
				it.AlsoIn = append(it.AlsoIn, s)
			}
			// Each database knows its own names and ranges (a package, a product):
			// the merged item keeps them all, what a version in use proves first.
			for _, af := range items[h].Affected {
				if h != owner[k] && !slices.Contains(it.Affected, af) {
					it.Affected = append(slices.Clip(it.Affected), af)
				}
			}
		}
		branchwise(it.Affected) // the databases may give the ranges of one package's branches apart
		slices.SortStableFunc(it.Affected, func(a, b Affected) int {
			return cmp.Compare(statusOrder(a.Status), statusOrder(b.Status))
		})
		out = append(out, it)
	}
	return out, truncated
}

// maxLostPackages bounds the packages a truncation names.
const maxLostPackages = 12

// lostPackages names the packages in use with flaws among the keys left out
// (ks[kept:]), each with the highest fixed release among all its flaws.
func lostPackages(items []Item, owner map[string]int, ks []string, kept int) []string {
	fix := map[string]string{} // package@version: the highest fix of its flaws
	lost := map[string]bool{}
	var order []string
	for n, k := range ks {
		for _, a := range items[owner[k]].Affected {
			if a.Status != StatusAffected || a.InUse == "" {
				continue
			}
			p := a.Package + "@" + a.InUse
			if _, seen := fix[p]; !seen {
				fix[p] = ""
			}
			if a.Fixed != "" && (fix[p] == "" || compareVersions(a.Fixed, fix[p]) > 0) {
				fix[p] = a.Fixed
			}
			if n >= kept && !lost[p] {
				lost[p] = true
				order = append(order, p)
			}
		}
	}
	var out []string
	for _, p := range order[:min(len(order), maxLostPackages)] {
		if fix[p] != "" {
			out = append(out, p+" (all its flaws fixed in "+fix[p]+")")
		} else {
			out = append(out, p)
		}
	}
	if len(order) > maxLostPackages {
		out = append(out, fmt.Sprintf("and %d more packages", len(order)-maxLostPackages))
	}
	return out
}

// itemID identifies an item by its CVE when databases may merge it (the one
// listing it first can change between runs), otherwise by its source and link.
func itemID(it Item) string {
	key := it.cve
	if key == "" {
		key = it.Source + "\n" + cmp.Or(it.URL, it.Title)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:6])
}

// absolute resolves a link found in a feed against the feed URL.
func absolute(base, link string) string {
	b, err := neturl.Parse(base)
	if err != nil || link == "" {
		return link
	}
	l, err := b.Parse(link)
	if err != nil {
		return link
	}
	return l.String()
}

// selectSources keeps the sources carrying one of the tags, plus the general
// ones. Without tags, every source is selected.
func selectSources(sources []source.Source, tags []string) []source.Source {
	if len(tags) == 0 {
		return sources
	}
	return slices.DeleteFunc(slices.Clone(sources), func(s source.Source) bool {
		return !s.IsGeneral() && !slices.ContainsFunc(s.Tags, func(t string) bool { return slices.Contains(tags, t) })
	})
}

// keep applies the source keywords, and for a general source, the requested
// tags and keywords.
func keep(s source.Source, e entry, words []*regexp.Regexp) bool {
	text := matchText(e)
	if len(s.Keywords) > 0 && !slices.ContainsFunc(matchers(s.Keywords), func(re *regexp.Regexp) bool { return re.MatchString(text) }) {
		return false
	}
	if s.IsGeneral() && len(words) > 0 {
		return slices.ContainsFunc(words, func(re *regexp.Regexp) bool { return re.MatchString(text) })
	}
	return true
}

// links are left out of the text words are matched against: a mailing list
// post linking to github.com is not about GitHub.
var links = regexp.MustCompile(`(?i)\bhttps?://\S+|\b(?:[\w-]+\.)+(?:com|org|net|io|dev)/\S*`)

func matchText(e entry) string {
	return links.ReplaceAllString(e.Title+" "+e.Summary, " ")
}

// matchers builds case-insensitive whole-word patterns ("node" matches
// "Node.js" but not "nodes").
func matchers(words []string) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, w := range words {
		if w = strings.TrimSpace(w); w != "" && w != source.General {
			out = append(out, regexp.MustCompile(`(?i)(^|[^\pL\pN])`+regexp.QuoteMeta(w)+`($|[^\pL\pN])`))
		}
	}
	return out
}

// priority ranks an unscored CVE as high: fresh CVEs wait days for a score.
// An advisory of a package database without a score nor a severity word is
// placed in the middle: ranked high, it pushed the scored high ones out.
func priority(e entry, packages bool) float64 {
	if packages {
		return cmp.Or(e.Rank, e.Score, 5)
	}
	return cmp.Or(e.Rank, e.Score, 9)
}

// MaxTerms bounds the requests made to search sources: without a key, the
// NVD allows one every 6 seconds.
const MaxTerms = 8

// preciseTerms maps the match terms of the tags given with a version and a
// product of the NVD dictionary to the names of that product.
//
// Every tag or keyword given with a version is in it: the EUVD, which names no
// product, does not count for them. The names are nil for a word without a
// product in the dictionary: the NVD records it finds are then all kept.
func (f *Fetcher) preciseTerms(q Query, terms []string) map[string][]string {
	out := map[string][]string{}
	for _, t := range append(slices.Clone(q.Tags), q.Keywords...) {
		t = strings.ToLower(strings.TrimSpace(t))
		if q.Versions[t] == "" {
			continue
		}
		term := t
		if alias, ok := f.Search.Aliases[t]; ok {
			term = alias
		}
		if !slices.Contains(terms, term) {
			continue
		}
		out[term] = nil
		if f.Search.CPE[t] != "" {
			out[term] = append(f.productNames(t), normalName(t))
		}
	}
	return out
}

// matchTerms returns the words entries of general sources are matched
// against: every tag and keyword, with the aliases of sources/search.yaml.
func matchTerms(q Query, s source.Search) []string {
	var out []string
	words := append(slices.Clone(q.Tags), q.Keywords...)
	if len(q.Order) > 0 { // the order given on the command line, tags and keywords mixed
		at := func(w string) int {
			if i := slices.Index(q.Order, strings.ToLower(strings.TrimSpace(w))); i >= 0 {
				return i
			}
			return len(q.Order) // from a profile: after what was given
		}
		slices.SortStableFunc(words, func(a, b string) int { return cmp.Compare(at(a), at(b)) })
	}
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if alias, ok := s.Aliases[w]; ok {
			w = alias
		}
		if w != "" && w != source.General && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// searchTerms returns the words search sources are queried with: the match
// terms, minus the tags sources/search.yaml skips (an explicit keyword is
// still searched), up to MaxTerms in the order given; left holds the rest.
//
// A skipped tag that has a product in the NVD dictionary (cpe in
// sources/search.yaml) is searched there by product instead: the word is
// ambiguous, the product is not. Those have their own limit of MaxTerms.
func searchTerms(q Query, s source.Search) (searched terms, left []string) {
	var cpes []string
	tags := slices.DeleteFunc(slices.Clone(q.Tags), func(t string) bool {
		t = strings.ToLower(strings.TrimSpace(t))
		if !slices.Contains(s.Skip, t) {
			return false
		}
		if cpe := s.CPE[t]; cpe != "" && !slices.Contains(cpes, cpe) {
			if len(cpes) < MaxTerms {
				cpes = append(cpes, cpe)
			} else {
				left = append(left, t)
			}
		}
		return true
	})
	out := matchTerms(Query{Tags: tags, Keywords: q.Keywords, Order: q.Order}, s)
	n := min(len(out), MaxTerms)
	return terms{words: out[:n], cpes: cpes}, append(out[n:], left...)
}

// terms is what the search sources are queried with.
type terms struct {
	words []string // every search source
	cpes  []string // vendor:product, for the NVD only
}

// gate spaces out requests to an API with a strict rate limit.
type gate struct {
	mu    sync.Mutex
	delay time.Duration
	last  time.Time
}

func (g *gate) wait(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d := g.delay - time.Since(g.last); !g.last.IsZero() && d > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
	g.last = time.Now()
	return nil
}

func (f *Fetcher) read(ctx context.Context, s source.Source, terms terms, q Query, nvd, euvd *gate) ([]entry, error) {
	since := q.Since
	github := cmp.Or(f.GitHubAPI, "https://api.github.com")
	now := f.Now().UTC()
	switch s.Type {
	case source.TypeGitHubAdvisories:
		u := github + "/repos/" + s.Repo + "/security-advisories?per_page=100&sort=published&direction=desc"
		tag, version := versionOfSource(s, q)
		if version == "" {
			return f.readGitHub(ctx, u, since, parseGitHubAdvisories)
		}
		// With the version of the project, every advisory of the repository
		// hitting it is kept whatever its date, like OSV: the project's own
		// advisories reach OSV.dev days later, if ever.
		entries, err := f.readGitHub(ctx, u, time.Time{}, parseGitHubAdvisories)
		given := allPackages(q)
		for i := range entries {
			for j, a := range entries[i].Affected {
				if a.Package == "" {
					entries[i].Affected[j].Package = tag // the repository's own product
				} else if !f.ofRepository(a.Package, tag) || unlisted(a.Package, given) {
					continue
				}
				// Ranges written by hand, with the fixes apart: the fixes listed
				// decide, branch by branch. A package the lockfile holds is
				// compared with its own version: the MongoDB Node.js driver's
				// advisories are read under the mongodb tag, the server's version.
				versions := []string{version}
				if locked := lockedVersions(entries[i].Affected[j].Package, given); len(locked) > 0 {
					versions = locked
				}
				for _, v := range versions {
					if status, fixed, ok := repoStatus(v, a.Versions, a.Fixed); ok {
						entries[i].Affected[j].InUse, entries[i].Affected[j].Status = v, status
						if fixed != "" {
							entries[i].Affected[j].Fixed = fixed
						}
						if status == StatusAffected {
							break
						}
					}
				}
			}
			branchwise(entries[i].Affected)
			// Possibly, for a release (not a branch): an earlier release of the
			// branch a record names alone, kept for the reader to judge.
			entries[i].Current = slices.ContainsFunc(entries[i].Affected, func(a Affected) bool {
				return a.Status == StatusAffected || a.Status == StatusPossiblyAffected && !isBranch(a.InUse)
			})
		}
		return entries, err
	case source.TypeGitHubAdvisoryDatabase:
		u := github + "/advisories?per_page=100&ecosystem=" + neturl.QueryEscape(s.Ecosystem) +
			"&published=" + neturl.QueryEscape(">="+since.UTC().Format(time.DateOnly))
		packages := packagesFor(q, s.Ecosystem)
		if len(packages) == 0 {
			// The whole ecosystem only for its package manager's tag (pip, npm):
			// the runtime's (python, node) would bring every library's advisory.
			if len(q.Tags) > 0 && !slices.ContainsFunc(q.Tags, func(t string) bool { return NormalEcosystem(t) == NormalEcosystem(s.Ecosystem) }) {
				return nil, nil
			}
			return f.readGitHub(ctx, u+"&type=reviewed", since, parseGitHubAdvisoryDatabase)
		}
		// The packages go in the URL: a whole lockfile is asked about in batches,
		// or GitHub answers HTTP 414.
		var (
			out  []entry
			errs []error
		)
		// OSV.dev compares no version of a GitHub Action: their known advisories
		// are read here whatever their date, and compared with the version given.
		actions := NormalEcosystem(s.Ecosystem) == "actions"
		if actions {
			u, since = github+"/advisories?per_page=100&ecosystem="+neturl.QueryEscape(s.Ecosystem), time.Time{}
		}
		for _, batch := range urlBatches(packages, ghsaAffectsLength) {
			bu := u + "&affects=" + neturl.QueryEscape(strings.Join(batch, ","))
			reviewed, err := f.readGitHub(ctx, bu+"&type=reviewed", since, parseGitHubAdvisoryDatabase)
			if actions {
				for i := range reviewed {
					reviewed[i].Affected = annotate(reviewed[i].Affected, Query{Packages: batch}, false)
					reviewed[i].Current = slices.ContainsFunc(reviewed[i].Affected, func(a Affected) bool { return a.Status == StatusAffected })
				}
			}
			// Malicious versions of the project's packages: a thousand a month in npm,
			// so they are only read for the packages given.
			malware, merr := f.readGitHub(ctx, bu+"&type=malware", since, parseGitHubMalware)
			out = append(append(out, reviewed...), malware...)
			errs = append(errs, err, merr)
		}
		// A package in two batches never: each advisory comes once per batch it hits.
		seen := map[string]bool{}
		out = slices.DeleteFunc(out, func(e entry) bool {
			if seen[e.URL] {
				return true
			}
			seen[e.URL] = true
			return false
		})
		return out, errors.Join(errs...)
	case source.TypeKEV:
		return f.readOne(ctx, s.URL, "", parseKEV)
	case source.TypeEUVD:
		return f.readOne(ctx, s.URL, "", parseEUVD)
	case source.TypeNVD:
		// Whole hours keep the URL, hence the cache, stable within the hour.
		end := now.Truncate(time.Hour).Add(time.Hour)
		start := since.UTC().Truncate(24 * time.Hour)
		if oldest := end.Add(-120 * 24 * time.Hour); start.Before(oldest) {
			start = oldest // the API caps the range at 120 days
		}
		const layout = "2006-01-02T15:04:05.000Z"
		period := "&pubStartDate=" + start.Format(layout) + "&pubEndDate=" + end.Format(layout)
		read := func(ctx context.Context, u, api string) ([]entry, error) {
			return f.readOne(ctx, u, api, func(data []byte) ([]entry, error) { return parseNVD(data, f.Search.CPE, minScore) })
		}
		// By product first: these records are kept whatever their wording.
		out, err := f.search(ctx, terms.cpes, func(cpe string) string {
			return s.URL + "?virtualMatchString=" + neturl.QueryEscape("cpe:2.3:a:"+cpe) + period
		}, "nvd", nvd, read)
		seen := map[string]bool{}
		for i := range out {
			out[i].Exact = true
			seen[out[i].URL] = true
		}
		byWord, werr := f.search(ctx, terms.words, func(term string) string {
			return s.URL + "?keywordSearch=" + neturl.QueryEscape(term) + period
		}, "nvd", nvd, read)
		for _, e := range byWord {
			if !seen[e.URL] {
				out = append(out, e)
			}
		}
		return out, errors.Join(err, werr)
	case source.TypeNVDProduct:
		// Every record of the product, whatever its score: it is the source of
		// the technology, and the cap keeps the most severe.
		end := now.Truncate(time.Hour).Add(time.Hour)
		start := since.UTC().Truncate(24 * time.Hour)
		if oldest := end.Add(-120 * 24 * time.Hour); start.Before(oldest) {
			start = oldest // the API caps the range at 120 days
		}
		const layout = "2006-01-02T15:04:05.000Z"
		u := s.URL + "?virtualMatchString=" + neturl.QueryEscape("cpe:2.3:a:"+s.Product) + "&pubStartDate=" + start.Format(layout) + "&pubEndDate=" + end.Format(layout)
		if nvd != nil && !f.isCached(u) {
			if err := nvd.wait(ctx); err != nil {
				return nil, err
			}
		}
		return f.readOne(ctx, u, "nvd", func(data []byte) ([]entry, error) {
			return parseNVD(data, map[string]string{s.Tags[0]: s.Product}, 0)
		})
	case source.TypeOSV:
		packages := packagesFor(q, s.Ecosystem)
		if s.Ecosystem == "Go" {
			packages = goToolchain(packages, q.Versions["go"])
		}
		return f.readOSV(ctx, s.Ecosystem, packages, q.Components)
	case source.TypePackagist:
		packages := withComponents(packagesFor(q, "composer"), q.Components, "Packagist")
		// The whole ecosystem only for the package manager's tag: php alone would
		// list every Laravel, Magento and Contao advisory of the week.
		if len(packages) == 0 && len(q.Tags) > 0 && !slices.Contains(q.Tags, "composer") {
			return nil, nil
		}
		return f.readPackagist(ctx, s.URL, packages, since)
	case source.TypeRubySec:
		return f.readRubySec(ctx, s.URL, withComponents(packagesFor(q, "rubygems"), q.Components, "RubyGems"), q.Versions, since)
	case source.TypeNuclei:
		return f.readOne(ctx, s.URL, "", parseNuclei)
	case source.TypeMetasploit:
		return f.readOne(ctx, s.URL, "", parseMetasploit)
	case source.TypeEUVDSearch:
		// The scores below 7 are dropped anyway: filtering them here saves pages.
		return f.search(ctx, terms.words, func(term string) string {
			return s.URL + "?size=" + fmt.Sprint(euvdPageSize) + "&fromScore=7&toScore=10&text=" + neturl.QueryEscape(term) +
				"&fromDate=" + since.UTC().Format(time.DateOnly) + "&toDate=" + now.Format(time.DateOnly)
		}, "", nil, func(ctx context.Context, u, _ string) ([]entry, error) { return f.readEUVDPages(ctx, u, euvd) })
	default:
		return f.readOne(ctx, s.URL, "", parseFeed)
	}
}

func (f *Fetcher) readOne(ctx context.Context, url, api string, parse func([]byte) ([]entry, error)) ([]entry, error) {
	data, _, err := f.get(ctx, url, api)
	if err != nil {
		return nil, err
	}
	return parse(data)
}

// MaxPages bounds the pages read from a paginated API for one query: beyond,
// the query is too broad to be useful, and the gap is reported.
const MaxPages = 10

// readGitHub follows the pages of a GitHub list sorted newest first, until
// an entry is older than since. A list cut short is reported with what was read.
func (f *Fetcher) readGitHub(ctx context.Context, url string, since time.Time, parse func([]byte) ([]entry, error)) ([]entry, error) {
	var out []entry
	for page := 1; ; page++ {
		data, next, err := f.get(ctx, url, "github")
		if err != nil {
			return out, err
		}
		entries, err := parse(data)
		if err != nil {
			return out, err
		}
		out = append(out, entries...)
		if next == "" || len(entries) > 0 && entries[len(entries)-1].Published.Before(since) {
			return out, nil
		}
		if page == MaxPages {
			return out, fmt.Errorf("partial: more than %d pages of advisories, only the most recent were read (narrow with --package or --since)", MaxPages)
		}
		url = next
	}
}

const euvdPageSize = 100

// readEUVDPages reads every page of an EUVD search, which gives its total.
func (f *Fetcher) readEUVDPages(ctx context.Context, url string, g *gate) ([]entry, error) {
	var out []entry
	for page := 0; ; page++ {
		u := url + "&page=" + fmt.Sprint(page)
		if !f.isCached(u) {
			if err := g.wait(ctx); err != nil {
				return out, err
			}
		}
		data, _, err := f.get(ctx, u, "")
		if err != nil {
			return out, err
		}
		entries, err := parseEUVD(data)
		if err != nil {
			return out, err
		}
		out = append(out, entries...)
		total := euvdTotal(data)
		if (page+1)*euvdPageSize >= total {
			return out, nil
		}
		if page+1 == MaxPages {
			return out, fmt.Errorf("partial: %d records, only %d read (use more precise keywords or a shorter --since)", total, MaxPages*euvdPageSize)
		}
	}
}

// search queries a search source once per term and merges the results.
func (f *Fetcher) search(ctx context.Context, terms []string, url func(string) string, api string, g *gate, read func(ctx context.Context, url, api string) ([]entry, error)) ([]entry, error) {
	var (
		out  []entry
		errs []error
		seen = map[string]bool{}
	)
	for _, term := range terms {
		u := url(term)
		if g != nil && !f.isCached(u) {
			if err := g.wait(ctx); err != nil {
				return out, err
			}
		}
		entries, err := read(ctx, u, api)
		if err != nil { // a partial read keeps what it got
			errs = append(errs, fmt.Errorf("%q: %w", term, err))
		}
		for _, e := range entries {
			if !seen[e.URL] {
				seen[e.URL] = true
				out = append(out, e)
			}
		}
	}
	return out, errors.Join(errs...)
}

const maxBody = 32 << 20 // the KEV catalog is a few MB, the Metasploit one about 12

func (f *Fetcher) isCached(url string) bool {
	path := f.cachePath(url)
	if _, ok := f.cached(path); ok {
		return true
	}
	return f.down(path) != nil
}

// get downloads url, and returns the link to the next page a GitHub list
// gives. api names the API it belongs to ("github", "nvd"), so the right
// headers and rate-limit hints are used.
func (f *Fetcher) get(ctx context.Context, url, api string) (data []byte, next string, err error) {
	return f.do(ctx, url, "", api)
}

// post sends a JSON body. The answer is cached like a download: the APIs
// queried this way (OSV) only read.
func (f *Fetcher) post(ctx context.Context, url, body string) ([]byte, error) {
	data, _, err := f.do(ctx, url, body, "")
	return data, err
}

func (f *Fetcher) do(ctx context.Context, url, body, api string) (data []byte, next string, err error) {
	github := api == "github"
	cache := f.cachePath(url + body)
	if data, ok := f.cached(cache); ok {
		if link, ok := f.cached(cache + ".next"); ok {
			next = string(link)
		}
		return data, next, nil
	}
	if err := f.down(cache); err != nil {
		return nil, "", err
	}
	method, payload := http.MethodGet, io.Reader(nil)
	if body != "" {
		method, payload = http.MethodPost, strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, payload)
	if err != nil {
		return nil, "", err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", f.UserAgent)
	if github && f.github != nil {
		select {
		case f.github <- struct{}{}:
			defer func() { <-f.github }()
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	if github {
		req.Header.Set("Accept", "application/vnd.github+json")
		if f.GitHubToken != "" {
			req.Header.Set("Authorization", "Bearer "+f.GitHubToken)
		}
	}
	if api == "nvd" && f.NVDAPIKey != "" && !f.nvdKeyRejected() {
		req.Header.Set("apiKey", f.NVDAPIKey)
	}
	var resp *http.Response
	for attempt := 1; ; attempt++ {
		resp, err = f.Client.Do(req)
		if err != nil {
			// The NVD also times out for a moment: tried again like a 503.
			if api != "nvd" || attempt == nvdAttempts || ctx.Err() != nil {
				err = fmt.Errorf("unreachable: %w", err)
				if ctx.Err() == nil {
					f.markDown(cache, err)
				}
				return nil, "", err
			}
			select {
			case <-ctx.Done():
				return nil, "", ctx.Err()
			case <-time.After(time.Duration(attempt) * f.RetryDelay):
			}
			continue
		}
		// The NVD often answers 502 to 504 for a moment, and 403 or 429 when
		// requests come too close: a later try usually works, later still for
		// the rate limit, which counts requests over 30 seconds.
		limited := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden
		if api != "nvd" || attempt == nvdAttempts || !limited && (resp.StatusCode < 502 || resp.StatusCode > 504) {
			break
		}
		resp.Body.Close()
		wait := time.Duration(attempt) * f.RetryDelay
		if limited {
			wait *= 3
			// Every NVD request waits, not only this one: the limit counts them all.
			if f.nvdGate != nil {
				f.nvdGate.hold(wait)
			}
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(wait):
		}
		// The try again counts against the limit like any request: it takes its turn.
		if f.nvdGate != nil {
			if err := f.nvdGate.wait(ctx); err != nil {
				return nil, "", err
			}
		}
	}
	defer resp.Body.Close()
	// A key the NVD does not know (a typo, a new key not yet activated from
	// the link it emails) makes every request fail with 404: the searches run
	// again without it, at the pace the NVD allows without a key, and the
	// rejection is reported once.
	if api == "nvd" && req.Header.Get("apiKey") != "" && resp.StatusCode == http.StatusNotFound && strings.Contains(strings.ToLower(resp.Header.Get("message")), "apikey") {
		if f.nvdRejected != nil {
			f.nvdRejected.Store(true)
		}
		if f.nvdGate != nil {
			f.nvdGate.slowTo(nvdDelayWithoutKey)
		}
		return f.do(ctx, url, body, api)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, "", fmt.Errorf("read failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		if github && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) {
			if f.GitHubToken != "" {
				return nil, "", fmt.Errorf("GitHub API rate limit reached (HTTP %d) despite the token: run again in a few minutes", resp.StatusCode)
			}
			return nil, "", fmt.Errorf("GitHub API rate limit reached (HTTP %d): set GITHUB_TOKEN to raise it", resp.StatusCode)
		}
		if api == "nvd" && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) {
			return nil, "", fmt.Errorf("NVD API rate limit reached (HTTP %d): set NVD_API_KEY to raise it", resp.StatusCode)
		}
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if github {
		if m := nextLink.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			next = m[1]
		}
	}
	if cache != "" {
		_ = os.MkdirAll(filepath.Dir(cache), 0o700)
		// A cache that cannot be written only costs a refetch.
		f.writeCache(cache, data)
		if next != "" {
			f.writeCache(cache+".next", []byte(next))
		}
	}
	return data, next, nil
}

// nvdAttempts bounds the tries of one NVD request answering 502 to 504.
const nvdAttempts = 3

// nvdDelayWithoutKey is the pause the NVD asks between two requests without a
// key: 5 requests per 30 seconds.
const nvdDelayWithoutKey = 6500 * time.Millisecond

// NVDKeyRejected is the failure reported when the NVD refuses NVD_API_KEY.
const NVDKeyRejected = "the NVD rejected NVD_API_KEY (HTTP 404, \"Invalid apiKey\"): its searches ran without the key, at the slower pace; check the key (a new one works once activated from the link the NVD emails) or unset it"

// nvdKeyRejected tells whether the NVD refused the key during this run.
func (f *Fetcher) nvdKeyRejected() bool {
	return f.nvdRejected != nil && f.nvdRejected.Load()
}

// hold makes the next request through the gate wait at least d from now.
func (g *gate) hold(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if next := time.Now().Add(d - g.delay); next.After(g.last) {
		g.last = next
	}
}

// slowTo raises the pause of a gate that paces its requests, never lowers it.
func (g *gate) slowTo(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.delay > 0 {
		g.delay = max(g.delay, d)
	}
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func (f *Fetcher) writeCache(path string, data []byte) {
	if os.WriteFile(path, data, 0o600) == nil {
		_ = os.Chtimes(path, f.Now(), f.Now()) // age is measured with the same clock
	}
}

func (f *Fetcher) cachePath(url string) string {
	if f.CacheDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(f.CacheDir, hex.EncodeToString(sum[:16]))
}

func (f *Fetcher) cached(path string) ([]byte, bool) {
	data, _, ok := f.fresh(path, f.CacheTTL)
	return data, ok
}

// fresh reads the cache file at path when it is younger than ttl, and tells
// when it was written.
func (f *Fetcher) fresh(path string, ttl time.Duration) (data []byte, at time.Time, ok bool) {
	if path == "" || ttl <= 0 {
		return nil, time.Time{}, false
	}
	info, err := os.Stat(path)
	if err != nil || f.Now().Sub(info.ModTime()) > ttl {
		return nil, time.Time{}, false
	}
	data, err = os.ReadFile(path)
	return data, info.ModTime(), err == nil
}

// markDown remembers, for FailureTTL, that the URL cached at path could not
// be reached: the runs sharing the cache then report it down at once instead
// of waiting for it in turn. An HTTP error is not remembered: it answers fast.
func (f *Fetcher) markDown(path string, err error) {
	if path == "" || f.FailureTTL <= 0 {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	f.writeCache(path+".down", []byte(err.Error()))
}

// down returns the failure markDown remembered for the URL cached at path,
// with when it was seen and when the URL is tried again, or nil.
func (f *Fetcher) down(path string) error {
	if path == "" {
		return nil
	}
	msg, at, ok := f.fresh(path+".down", f.FailureTTL)
	if !ok {
		return nil
	}
	return fmt.Errorf("%s (failed at %s, not tried again before %s)", msg, at.UTC().Format("15:04 UTC"), at.Add(f.FailureTTL).UTC().Format("15:04 UTC"))
}

// ParseSince reads a duration such as 24h, 7d or 2w.
func ParseSince(s string) (time.Duration, error) {
	if n, unit, ok := cutUnit(s); ok {
		switch unit {
		case "d":
			return time.Duration(n) * 24 * time.Hour, nil
		case "w":
			return time.Duration(n) * 7 * 24 * time.Hour, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, errors.New("use a duration such as 24h, 7d or 2w")
	}
	return d, nil
}

func cutUnit(s string) (int, string, bool) {
	if len(s) < 2 {
		return 0, "", false
	}
	var n int
	if _, err := fmt.Sscanf(s[:len(s)-1], "%d", &n); err != nil || n <= 0 || fmt.Sprint(n) != s[:len(s)-1] {
		return 0, "", false
	}
	return n, s[len(s)-1:], true
}
