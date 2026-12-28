# Phase 0B simulator probes

Disposable qualification code for iOS Simulator. The deployment setting of 17.0 is a hypothesis. Record the actual platform, SDK, runtime build and source revision for every observation. These probes use Apple frameworks and synthetic data. The repository license applies to the original qualification code (AGPL-3.0-only).

## Hosted restart experiment

This revision selects only the independent observer type check and the disposable restart experiment. The earlier RouteA and Smoke instructions below document the preserved baseline. No earlier test is rerun by this driver.

The host checks both manifests. It type-checks `restart/Observer.swift` without linking it. The only executable contains Probe, Writer and Reader. It uses a single new iPhone simulator, four distinct launches per row and three frozen synthetic inputs. No account, permission operation, Contacts access, original re-encoding, network client, signing identity, distribution or upload step belongs in the probe. The host inspects the binary and refuses signatures other than default simulator linker metadata.

`ci/restart.py` predeclares eleven isolated trials. Each starts with two durable revisions and immutable receipts. Stop before context save, after external placement, or after successful save with acknowledgement withheld. Observe the selected guest process exit. Hold an old descriptor through the transition. Compare a new read-only process and a second independent launch against external intent. Preserve retired originals and ambiguous placements until guest disposal. Current live sizes exclude old revisions. Missing evidence, changed database or WAL bytes, duplicate identities, timeouts and incomplete cleanup leave qualification open.

The host checks a 90-second per-row budget at stage boundaries and stops starting rows after 19 minutes 30 seconds. The workflow limit is 25 minutes. Never substitute a timeout for an exit event. Process termination does not test power loss. This experiment cannot establish actual Contacts effects, hardware protection, OS backup or complete case acceptance.

## Preserved baseline

### Inputs and checks

From `Qualification/Phase0B` run the following checks on a machine with Python 3.10+ and Perl shasum.

```sh
shasum -a 256 --check NATIVE_SHA256SUMS
python3 -B -m unittest discover -s ci -v
```

The 24 entries cover the Debug-only Xcode project, shared schemes, Swift sources, inventory script, data and truth. The Python tests exercise the evidence reader with invented results. The Xcode test bundle has its own six-method inventory. The artwork contains fictional examples rendered with DejaVu Sans and DejaVu Sans Bold. The JPEGs are orientation variants of the same calibration card. The D08 reverse is a separate person's byte control. Keep these fixtures out of held-out recognition sets.

## Simulator procedure

Use Xcode 27, Swift 6, a matching iOS 27 SDK and an available iOS 27 iPhone runtime. The 17.0 deployment setting remains provisional. Run `/bin/sh next_native/inventory.sh` for tool and runtime discovery. Exit 3 indicates an unavailable prerequisite. Review paths and identifiers privately. Keep both schemes unsigned and simulator-only. Use a fresh disposable simulator without personal data, accounts or sync. Stop if signing, a new runtime, a grant workaround or account setup is required.

- **RouteA** builds a single-use manual editor probe. Check the built simulator platform, executable and sole Contacts purpose. The automated job only builds and inspects this target.
- **Smoke** uses a separate inert host. Build for testing, check its product and bundled bytes, then test the entire scheme once with parallel testing disabled. Keep per-method outcomes, including failures. Missing, repeated, skipped or unrelated tests invalidate the run. A RouteA build failure still permits an independent Smoke attempt.

| Exact XCTest method | Measurement |
| --- | --- |
| `testSelectedFixtureAndDerivative` | D01 byte identity and eight EXIF transforms, preview long edge ≤300 px and 140 × 80 grayscale mean absolute error <10. |
| `testDetachedVCardCountAndLabelsSmoke` | Two same-name subjects with distinct title and work email pairs. Compare the emitted attachment and digest separately from the Contacts decoder. |
| `testCoreDataInlineOrExternalRoundTrip` | Separate inline and external trials. Reopen read-only with a new coordinator and verify both owners, references, bytes and hashes. |
| `testVisionCleanD01Smoke` | Six accurate en-US requests at one revision. Both phones and the email must each occur exactly once with line intersection over union ≥0.50 in all three repeats of at least one fixed correction setting. |
| `testReceiptReopenBoundaries` | Eight same-process transaction controls over two layouts. Rollback before save, commit before acknowledgement, explicit reassignment and deletion. |
| `testImageInputRefusals` | Bundled source, empty, truncated, unrecognized and numerical upper-bound decisions. No real 64 MP decode. |

The four original Smoke assertions still apply. Each method now emits a named text attachment. The reader binds each exported test and URL to the destination, default configuration, strict attachment inventory, receipt schema and exact frame pixels. It rejects failure-associated entries. The ImageIO replay and independent D01 pixels must agree. All nine calibration derivatives must measure 300 × 171 with the eight EXIF errors below 10. Invalid JSON, unexpected output or an unfamiliar export schema requires review. Protection is a separate observation. An unknown simulator class leaves device protection unresolved. No in-process rollback substitutes for loss of a process or power. The working image bounds here are experimental.

Review all six blue expected and orange detected overlays, including misses. Results apply to this calibration screen only. Full OCR scoring, offline operation, picker delivery, camera capture, recipient import, crash recovery and lock protection each need separate evidence.

## Manual editor trials

Before each arm verify a separate fresh authorization state, a writable isolated destination, the unchanged S00 sentinel, the account total and zero matches for the selected marker. Use the matching `truth/A01.json` through `truth/A05.json`. A01 cancels, A02 saves, A03 repeats with a new marker, A04 edits then saves and A05 edits then cancels. Expected increases in total and marker count are 0, 1, 1, 1 and 0 respectively.

Record prompts, choices, status, callback and dismissal in order. Independently compare counts, prior entries, sentinel, labels and final fields after dismissal, after reopening Contacts and after reopening the probe. Ambiguous unification or completion requires review. Never infer a write from a callback, retry an uncertain attempt, force a permission change or use a personal address book. Stop the route on any unintended effect or required broad grant. A06–A12 are separate existing-grant controls.

## Hosted evidence

The workflow limits execution to the public repository and the qualification branch on a standard GitHub-hosted Apple silicon Mac. It verifies a clean event SHA, prints the Git tree and input manifest digest, and uses a newly created simulator. Checkout v7.0.1 is pinned to its release commit with credential persistence disabled. Keep raw Xcode output, result bundles, attachment bytes and simulator identifiers local to the disposable job. Only selected measurements, hashes, statuses and diagnostic categories reach the log. The runner discards local results at teardown. Missing evidence leaves the affected check open. A successful job covers the automated probes alone.

### Additional diagnostics

The independent ObserverAPI.swift file is type-checked against the simulator SDK, outside all targets. It is never linked or run. A successful check establishes API availability only. No store is opened by that check. Do not infer grant, container or UI availability.

A synthetic transaction verifies the seed before editing, store UUID continuity across coordinators, single-link ownership and exact surviving bytes. Failure to detach prevents reclamation. Isolated rollback and an absent acknowledgement do not simulate process loss.

Read the first failing component and all later measurements. Distinguish compiler rejection, an incompatible environment, evidence errors, measured behavior, inconclusive results and a verified probe. A diagnostic-only receipt cannot override a failed, skipped or missing test. No case-level credit follows automatically. Keep raw Xcode diagnostics and account information off the public console. Normal work stops starting commands after 22 minutes of driver time, with cleanup allowed until 23 minutes 30 seconds. The outer job ceiling remains 25 minutes.
