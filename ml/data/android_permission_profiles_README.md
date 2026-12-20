# Android permission profile dataset

`android_permission_profiles.csv` contains 30 synthetic examples (10 low, 10 medium, and 10 high) using Android permission identifiers. The labels describe illustrative **permission-exposure scenarios**, not whether a real application is malicious. Examples were authored to exercise the scoring rules; none represents a real app or verified malware sample.

This dataset is not used to train an XGBoost classifier. It is small, synthetic, and its labels are based on the same permission combinations the transparent rule engine evaluates. Training and evaluating a classifier on it would mostly reproduce those rules and could give misleading metrics rather than demonstrate generalization. The detector therefore returns an explainable permission-exposure score and combination findings only.

For future training, collect a substantially larger, legally usable dataset of APK metadata with independent, reviewed labels (for example, reputable malware-analysis sources and benign apps matched by category, version, and release period). Deduplicate by package and version, split by package/source/time to prevent leakage, preserve label provenance, and report class balance and per-class precision/recall. Keep permission risk separate from a malware verdict.
