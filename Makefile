VM ?= vmleash

.PHONY: baseline check linux report test

baseline:  ## read-only snapshot of this Mac, saved as the baseline in state/
	PYTHONPATH=src python3 -m homesoc baseline

check:     ## new snapshot compared with the baseline; alerts and hygiene printed locally
	PYTHONPATH=src python3 -m homesoc check

linux:     ## Linux replays in a disposable Lima VM (needs sudo inside the VM)
	PYTHONPATH=src python3 -m homesoc linux-lab --vm $(VM)

report:    ## results/detections.md with replay results and counts only
	PYTHONPATH=src python3 -m homesoc report

test:
	uv run --quiet --with pytest pytest -q
