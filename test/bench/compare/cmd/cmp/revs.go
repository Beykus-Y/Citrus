package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The revision comparison (run.sh with REVS): Citrus built from two or more
// commits, all with the same config, client and sink, their runs interleaved.
// Unlike report and gate, which show medians, it pairs the repetitions and
// gives every difference a confidence interval, so that a difference that the
// number of repetitions cannot support is reported as such.

// revPrefix marks the server names of the revisions: rev-A, rev-B, ...
const revPrefix = "rev-"

func isRev(server string) bool { return strings.HasPrefix(server, revPrefix) }

// verdicts, from the interval of the change in the "better" direction
const (
	verdictRegression   = "REGRESSION"      // the whole interval is worse by more than the margin
	verdictWorse        = "worse"           // the whole interval is worse, but not all of it past the margin
	verdictBetter       = "better"          // the whole interval is better
	verdictSame         = "no change"       // the interval has zero and stays within the margin
	verdictInconclusive = "inconclusive"    // the interval has zero and reaches past the margin
	verdictFew          = "too few pairs"   // fewer than minPairs
	verdictMissing      = "FAIL (no value)" // in some repetition the candidate has no value (or a throughput of zero) where the reference has one
)

// verdict classifies an estimate; dir is higherBetter of the metric.
func verdict(r pairedRatio, dir int, margin float64) string {
	if !r.hasCI() {
		return verdictFew
	}
	lo, hi := r.Lo, r.Hi
	if dir < 0 { // orient: above 1 is better
		lo, hi = 1/r.Hi, 1/r.Lo
	}
	bad := 1 - margin
	switch {
	case hi < bad:
		return verdictRegression
	case hi < 1:
		return verdictWorse
	case lo > 1:
		return verdictBetter
	case lo >= bad && hi <= 1/bad:
		return verdictSame
	}
	return verdictInconclusive
}

type revRow struct {
	Proto   string  `json:"proto"`
	Metric  string  `json:"metric"`
	Title   string  `json:"title"`
	Unit    string  `json:"unit"`
	Better  string  `json:"better"` // higher or lower
	Ref     string  `json:"ref"`
	Cand    string  `json:"cand"`
	RefN    int     `json:"ref_n"` // repetitions with a value
	CandN   int     `json:"cand_n"`
	RefMed  float64 `json:"ref_median"`
	CandMed float64 `json:"cand_median"`
	pairedRatio
	Q       float64 `json:"q"` // P adjusted for the number of comparisons (Benjamini-Hochberg)
	Verdict string  `json:"verdict"`
	// Unpaired counts the repetitions left out: a value on one side only, or
	// one that is not positive (a memory difference within the noise).
	Unpaired int `json:"unpaired,omitempty"`
	format   string
}

// compareRevs computes a row for every protocol and metric both or one of
// ref and cand have a value for. runs is keyed by proto, server.
func compareRevs(runs map[[2]string][]*result, protos []string, ref, cand string, margin float64) []revRow {
	var rows []revRow
	for _, p := range protos {
		for _, m := range metrics {
			dir := higherBetter(m.key)
			if dir == 0 {
				continue
			}
			values := func(s string) map[int]float64 {
				v := map[int]float64{}
				for _, r := range runs[[2]string{p, s}] {
					if x, ok := m.get(r); ok {
						v[r.Rep] = x
					}
				}
				return v
			}
			a, b := values(ref), values(cand)
			if len(a) == 0 && len(b) == 0 {
				continue
			}
			failed := map[int]bool{} // counted as failed runs, not again in every metric
			for _, r := range runs[[2]string{p, cand}] {
				failed[r.Rep] = r.Error != ""
			}
			lost := false
			row := revRow{Proto: p, Metric: m.key, Title: m.title, Unit: m.unit, Better: "lower", Ref: ref, Cand: cand, format: m.fmt}
			if dir > 0 {
				row.Better = "higher"
			}
			var x, y []float64
			for _, rep := range sortedKeys(a, b) {
				va, oka := a[rep]
				vb, okb := b[rep]
				if !oka || !okb || va <= 0 || vb <= 0 {
					row.Unpaired++
					if va > 0 && !failed[rep] && (!okb || vb <= 0 && dir > 0) {
						lost = true
					}
					continue
				}
				x, y = append(x, va), append(y, vb)
			}
			row.RefN, row.CandN = len(a), len(b)
			row.RefMed, row.CandMed = medianOfMap(a), medianOfMap(b)
			row.pairedRatio = pairRatios(x, y)
			row.Verdict = verdict(row.pairedRatio, dir, margin)
			if lost || len(b) == 0 {
				row.Verdict = verdictMissing
			}
			rows = append(rows, row)
		}
	}
	var p []float64
	for _, r := range rows {
		if r.hasCI() {
			p = append(p, r.P)
		}
	}
	q := benjaminiHochberg(p)
	for i := range rows {
		rows[i].Q = 1
		if rows[i].hasCI() {
			rows[i].Q, q = q[0], q[1:]
		}
	}
	return rows
}

func sortedKeys(ms ...map[int]float64) []int {
	var keys []int
	for _, m := range ms {
		for k := range m {
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	return keys
}

func medianOfMap(m map[int]float64) float64 {
	if len(m) == 0 {
		return 0
	}
	var v []float64
	for _, x := range m {
		v = append(v, x)
	}
	slices.Sort(v)
	return median(v)
}

// errorCount adds up the errors of the connections and streams of a run.
func (r *result) errorCount() (n int) {
	for _, b := range r.Bulk {
		n += b.Errors
	}
	for _, h := range []*hsResult{r.Handshake, r.HandshakeHigh} {
		if h != nil {
			n += h.Errors
		}
	}
	if r.Memory != nil {
		for _, p := range r.Memory.Points {
			n += p.Errors
		}
	}
	if r.Latency != nil {
		n += r.Latency.Errors
	}
	if r.Cold != nil {
		n += r.Cold.Errors
	}
	return n
}

func cmdRevs(args []string) error {
	fs := flag.NewFlagSet("revs", flag.ExitOnError)
	dir := fs.String("dir", "", "results directory (runs/*.json)")
	pairs := fs.String("pairs", "", "comparisons, reference:candidate labels (default: every pair, in the order of the labels)")
	margin := fs.Float64("margin", 0.1, "a change past this share is a regression once the whole 95% interval is past it")
	gate := fs.String("gate", "", "reference:candidate: exit with an error when the candidate regressed or has failed runs")
	strict := fs.Bool("strict", false, "with -gate: inconclusive metrics, and those with too few pairs, are errors as well")
	fs.Parse(args)

	files, err := filepath.Glob(filepath.Join(*dir, "runs", "*.json"))
	if err != nil {
		return err
	}
	runs := map[[2]string][]*result{}
	var protos, labels []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var r result
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if !isRev(r.Server) {
			continue
		}
		label := strings.TrimPrefix(r.Server, revPrefix)
		k := [2]string{r.Proto, label}
		runs[k] = append(runs[k], &r)
		if !slices.Contains(protos, r.Proto) {
			protos = append(protos, r.Proto)
		}
		if !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	if len(runs) == 0 {
		return fmt.Errorf("no runs of a revision (%s*) in %s", revPrefix, filepath.Join(*dir, "runs"))
	}
	slices.SortFunc(protos, func(a, b string) int { return slices.Index(protoOrder, a) - slices.Index(protoOrder, b) })
	slices.Sort(labels)

	if *pairs == "" {
		var ps []string
		for i := range labels {
			for j := i + 1; j < len(labels); j++ {
				ps = append(ps, labels[i]+":"+labels[j])
			}
		}
		*pairs = strings.Join(ps, " ")
	}
	parsePair := func(s string) (string, string, error) {
		a, b, ok := strings.Cut(s, ":")
		if !ok || !slices.Contains(labels, a) || !slices.Contains(labels, b) {
			return "", "", fmt.Errorf("bad pair %q: want reference:candidate out of %v", s, labels)
		}
		return a, b, nil
	}

	var md strings.Builder
	md.WriteString("<!-- generated by `cmp revs` from runs/*.json -->\n\n# Revisions compared\n\n")
	if b, err := os.ReadFile(filepath.Join(*dir, "revs.txt")); err == nil {
		md.WriteString("```\n" + strings.TrimSpace(string(b)) + "\n```\n\n")
	}
	fmt.Fprintf(&md, "Change: geometric mean of candidate/reference over the paired repetitions, with its 95%% confidence "+
		"interval (paired t on the logarithms). %q: the whole interval is worse by more than %.0f%%. %q: the interval "+
		"reaches past %.0f%% on some side and has zero in it, so neither a change nor its absence is shown; more "+
		"repetitions would tell. \"*\": the change also stands after the correction for the number of metrics "+
		"compared (Benjamini-Hochberg, q < 0.05); one without it may be chance. The interval covers the variation "+
		"between the repetitions of this session only, not another machine or day.\n\n",
		verdictRegression, *margin*100, verdictInconclusive, *margin*100)

	// Failures first: what did not run is not in the tables below.
	md.WriteString("## Runs\n\n| protocol | revision | repetitions | failed runs | failed connections and streams |\n|---|---|---|---|---|\n")
	var failures []string
	failedRuns := map[string]int{} // label
	for _, p := range protos {
		reps := map[int]bool{}
		for _, l := range labels {
			for _, r := range runs[[2]string{p, l}] {
				reps[r.Rep] = true
			}
		}
		for _, l := range labels {
			rs := runs[[2]string{p, l}]
			failed, errs := len(reps)-len(rs), 0 // a repetition without a file is a failed one
			if failed > 0 {
				failures = append(failures, fmt.Sprintf("%s / %s: no file for %d of %d repetitions", p, l, failed, len(reps)))
			}
			for _, r := range rs {
				errs += r.errorCount()
				if r.Error != "" {
					failed++
					failures = append(failures, fmt.Sprintf("%s / %s / rep %d: %s", p, l, r.Rep, r.Error))
				}
				for _, a := range r.Anomalies {
					failures = append(failures, fmt.Sprintf("%s / %s / rep %d: %s", p, l, r.Rep, a))
				}
			}
			failedRuns[l] += failed
			fmt.Fprintf(&md, "| %s | %s | %d | %d | %d |\n", p, l, len(rs), failed, errs)
		}
	}
	replaced, err := filepath.Glob(filepath.Join(*dir, "replaced", "*.json"))
	if err != nil {
		return err
	}
	for _, f := range replaced {
		failures = append(failures, "repeated, not counted: replaced/"+filepath.Base(f))
	}
	md.WriteString("\nFailures and anomalies:\n\n")
	if len(failures) == 0 {
		md.WriteString("None.\n")
	}
	for _, f := range failures {
		md.WriteString("- " + f + "\n")
	}

	cf, err := os.Create(filepath.Join(*dir, "revs.csv"))
	if err != nil {
		return err
	}
	defer cf.Close()
	cw := csv.NewWriter(cf)
	cw.Write([]string{"ref", "cand", "proto", "metric", "unit", "better", "pairs", "unpaired", "ref_median", "cand_median", "ratio", "ci_lo", "ci_hi", "p", "q", "verdict"})
	var all []revRow
	for _, ps := range strings.Fields(*pairs) {
		ref, cand, err := parsePair(ps)
		if err != nil {
			return err
		}
		rows := compareRevs(runs, protos, ref, cand, *margin)
		fmt.Fprintf(&md, "\n## %s against %s\n", cand, ref)
		counts := map[string]int{}
		proto := ""
		var body strings.Builder
		for _, r := range rows {
			counts[r.Verdict]++
			if r.Proto != proto {
				proto = r.Proto
				fmt.Fprintf(&body, "\n### %s\n\n| metric | better | %s | %s | change | 95%% interval | pairs | |\n|---|---|---|---|---|---|---|---|\n", proto, ref, cand)
			}
			body.WriteString(r.markdown())
			cw.Write([]string{r.Ref, r.Cand, r.Proto, r.Metric, r.Unit, r.Better, fmt.Sprint(r.N), fmt.Sprint(r.Unpaired),
				g(r.RefMed), g(r.CandMed), g(r.Ratio), g(r.Lo), g(r.Hi), g(r.P), g(r.Q), r.Verdict})
		}
		var sum []string
		for _, v := range []string{verdictMissing, verdictRegression, verdictWorse, verdictBetter, verdictSame, verdictInconclusive, verdictFew} {
			if counts[v] > 0 {
				sum = append(sum, fmt.Sprintf("%d %s", counts[v], v))
			}
		}
		fmt.Fprintf(&md, "\n%d metrics: %s.\n%s", len(rows), strings.Join(sum, ", "), body.String())
		all = append(all, rows...)
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return err
	}
	for i := range all {
		if math.IsInf(all[i].Hi, 0) { // not in JSON
			all[i].Hi = 0
		}
	}
	if err := writeJSON(filepath.Join(*dir, "revs.json"), all); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dir, "revs.md"), []byte(md.String()), 0o644); err != nil {
		return err
	}
	fmt.Printf("%d runs -> %s\n", len(files), filepath.Join(*dir, "revs.md"))

	if *gate == "" {
		return nil
	}
	ref, cand, err := parsePair(*gate)
	if err != nil {
		return err
	}
	return gateRevs(compareRevs(runs, protos, ref, cand, *margin), failedRuns[cand], *strict)
}

// gateRevs is the verdict on a candidate: an error names every reason.
func gateRevs(rows []revRow, failedRuns int, strict bool) error {
	var errs []error
	if failedRuns > 0 {
		errs = append(errs, fmt.Errorf("%d failed run(s) of the candidate", failedRuns))
	}
	if len(rows) == 0 {
		errs = append(errs, errors.New("nothing was compared"))
	}
	for _, r := range rows {
		switch r.Verdict {
		case verdictRegression, verdictMissing:
		case verdictInconclusive, verdictFew:
			if !strict {
				continue
			}
		default:
			continue
		}
		errs = append(errs, fmt.Errorf("%s %s: %s, %s", r.Proto, r.Metric, r.Verdict, r.change()))
	}
	return errors.Join(errs...)
}

func g(v float64) string { return fmt.Sprintf("%.5g", v) }

func pctChange(ratio float64) string { return fmt.Sprintf("%+.1f%%", (ratio-1)*100) }

func (r revRow) change() string {
	switch {
	case r.N == 0:
		return "–"
	case !r.hasCI():
		return pctChange(r.Ratio)
	}
	return fmt.Sprintf("%s [%s, %s]", pctChange(r.Ratio), pctChange(r.Lo), pctChange(r.Hi))
}

func (r revRow) markdown() string {
	change, ci := "–", "–"
	if r.N > 0 {
		change = pctChange(r.Ratio)
	}
	if r.hasCI() {
		ci = pctChange(r.Lo) + " to " + pctChange(r.Hi)
	}
	v := r.Verdict
	switch v {
	case verdictRegression, verdictMissing:
		v = "**" + v + "**"
	}
	if r.hasCI() && r.Q < 0.05 {
		v += " *"
	}
	n := fmt.Sprint(r.N)
	if r.Unpaired > 0 {
		n += fmt.Sprintf(" (%d left out)", r.Unpaired)
	}
	val := func(n int, v float64) string {
		if n == 0 {
			return "–"
		}
		if r.format == "%.0f" && v < 10 {
			return fmt.Sprintf("%.2f", v) // throughput with NETEM
		}
		return fmt.Sprintf(r.format, v)
	}
	title := r.Title
	if r.Unit != "" {
		title += ", " + r.Unit
	}
	return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s |\n",
		title, r.Better, val(r.RefN, r.RefMed), val(r.CandN, r.CandMed), change, ci, n, v)
}
