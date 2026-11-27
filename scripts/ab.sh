#!/usr/bin/env bash
# Compare criterion benches between two git refs, alternating the sides on one pinned core.
#
# usage: scripts/ab.sh <ref-a> <ref-b> [criterion-filter] [rounds]
#
# Each ref is built in its own worktree under target/ab/. Each round runs A then B, and the next
# round runs B then A, so drift favors neither side. Only benches present on both sides compare.
# Set AB_CPU to choose the core. The default is core 3 when this process may use it, otherwise the
# first core it may use.
set -euo pipefail

ref_a=$1
ref_b=$2
filter=${3:-}
rounds=${4:-5}
allowed=$(awk '/^Cpus_allowed_list:/ { print $2 }' /proc/self/status)
if [ -z "${AB_CPU:-}" ] && taskset -c 3 true 2>/dev/null; then
    cpu=3
else
    cpu=${AB_CPU:-${allowed%%[-,]*}}
fi
if ! taskset -c "$cpu" true 2>/dev/null; then
    echo "cannot pin to CPU $cpu; this process may use CPUs $allowed" >&2
    exit 1
fi
root=$(git rev-parse --show-toplevel)
work=$root/target/ab
mkdir -p "$work"

# Print the path of a copy of the bench binary for one ref. The copy is per commit, because a
# shared CARGO_TARGET_DIR makes cargo report the same executable path for every worktree.
build() {
    local sha dir exe log
    sha=$(git -C "$root" rev-parse --short "$1")
    dir=$work/$sha
    log=$work/$sha.build.log
    if [ ! -d "$dir" ]; then
        if [ "$sha" = "$(git -C "$root" rev-parse --short HEAD)" ] && [ -n "$(git -C "$root" status --porcelain)" ]; then
            echo "HEAD has uncommitted changes; commit them before comparing" >&2
            exit 1
        fi
        git -C "$root" worktree add --detach --quiet "$dir" "$sha"
    fi
    if ! exe=$(cd "$dir" && cargo bench --locked --bench note --no-run --message-format=json 2>"$log" |
        jq -r 'select(.reason == "compiler-artifact" and .target.name == "note" and .executable != null) | .executable' |
        tail -1) || [ -z "$exe" ]; then
        echo "building $1 ($sha) failed:" >&2
        cat "$log" >&2
        exit 1
    fi
    cp "$exe" "$work/$sha.bin"
    echo "$work/$sha.bin"
}

bin_a=$(build "$ref_a")
bin_b=$(build "$ref_b")
out=$work/$(date +%Y%m%d-%H%M%S).tsv
echo "results: $out" >&2

run() {
    local side=$1 bin=$2
    taskset -c "$cpu" "$bin" --bench --output-format bencher --warm-up-time 1 --measurement-time 3 \
        ${filter:+"$filter"} 2>/dev/null |
        awk -v side="$side" -v round="$3" '/^test / { gsub(",", "", $5); print round "\t" side "\t" $2 "\t" $5 }' >>"$out"
}

for round in $(seq 1 "$rounds"); do
    if [ $((round % 2)) -eq 1 ]; then
        run A "$bin_a" "$round"
        run B "$bin_b" "$round"
    else
        run B "$bin_b" "$round"
        run A "$bin_a" "$round"
    fi
    echo "round $round/$rounds done" >&2
done

python3 - "$out" "$ref_a" "$ref_b" <<'EOF'
import collections, statistics, sys
path, ref_a, ref_b = sys.argv[1:]
runs = collections.defaultdict(lambda: {"A": [], "B": []})
for line in open(path):
    _, side, name, ns = line.split("\t")
    runs[name][side].append(float(ns))
print(f"A={ref_a} B={ref_b}  ns/iter: median [min-max] over rounds")
print(f"{'bench':<40} {'A':>24} {'B':>24} {'B/A':>7}")
fmt = lambda xs: f"{statistics.median(xs):.0f} [{min(xs):.0f}-{max(xs):.0f}]"
for name, sides in sorted(runs.items()):
    a, b = sides["A"], sides["B"]
    if a and b:
        ratio = statistics.median(b) / statistics.median(a)
        overlap = "" if max(b) < min(a) or max(a) < min(b) else " ~"
        print(f"{name:<40} {fmt(a):>24} {fmt(b):>24} {ratio:>6.2f}{overlap}")
    else:
        only = "A" if a else "B"
        print(f"{name:<40} only in {only}: {fmt(a or b)}")
print("~ = ranges overlap, treat as no measurable difference")
EOF
