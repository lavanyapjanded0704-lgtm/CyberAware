from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path

from ml.train_phishing_model import (
    _domain_group,
    load_raw_url_dataset,
    domain_aware_split,
    make_pipeline,
)
from sklearn.linear_model import LogisticRegression


class RawUrlTrainingTests(unittest.TestCase):
    def test_loads_only_raw_urls_normalizes_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dataset = Path(directory) / "urls.csv"
            with dataset.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=["URL", "label"])
                writer.writeheader()
                writer.writerow({"URL": "https://example.com/login", "label": "legitimate"})
                writer.writerow({"URL": "https://example.com/login", "label": "0"})
                writer.writerow({"URL": "http://192.0.2.10/verify", "label": "phishing"})
                writer.writerow({"URL": "javascript:alert(1)", "label": "phishing"})
            urls, labels, metadata = load_raw_url_dataset(
                dataset,
                dataset_profile="generic",
            )

        self.assertEqual(len(urls), 2)
        self.assertEqual(labels.tolist(), [0, 1])
        self.assertEqual(metadata["source_rows"], 4)
        self.assertEqual(metadata["final_rows"], 2)
        self.assertEqual(metadata["rejected_rows"], 1)
        self.assertEqual(metadata["exact_duplicate_urls_removed"], 1)

    def test_domain_split_keeps_domains_out_of_other_splits(self) -> None:
        urls = [
            f"https://host{index}.example{index}.com/path"
            for index in range(40)
        ]
        labels = [index % 2 for index in range(len(urls))]
        train_urls, validation_urls, test_urls, _, _, _ = domain_aware_split(
            urls,
            labels,
        )
        from ml.train_phishing_model import _domain_group

        train_domains = {_domain_group(url) for url in train_urls}
        validation_domains = {_domain_group(url) for url in validation_urls}
        test_domains = {_domain_group(url) for url in test_urls}
        self.assertTrue(train_domains.isdisjoint(validation_domains))
        self.assertTrue(train_domains.isdisjoint(test_domains))
        self.assertTrue(validation_domains.isdisjoint(test_domains))
        for split in (train_urls, validation_urls, test_urls):
            self.assertEqual(
                {labels[urls.index(url)] for url in split},
                {0, 1},
            )

    def test_phiusiil_mapping_uses_raw_url_and_label_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dataset = Path(directory) / "phiusiil.csv"
            with dataset.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=["FILENAME", "URL", "URLLength", "Title", "label"],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "FILENAME": "one",
                        "URL": "https://phishing-one.example/login",
                        "URLLength": 40,
                        "Title": "ignored webpage title",
                        "label": "0",
                    }
                )
                writer.writerow(
                    {
                        "FILENAME": "two",
                        "URL": "https://legitimate-two.example/home",
                        "URLLength": 42,
                        "Title": "also ignored",
                        "label": "1",
                    }
                )
                writer.writerow(
                    {
                        "FILENAME": "duplicate",
                        "URL": "https://phishing-one.example/login",
                        "URLLength": 40,
                        "Title": "not used",
                        "label": "0",
                    }
                )
            urls, labels, metadata = load_raw_url_dataset(dataset)

        self.assertEqual(len(urls), 2)
        self.assertEqual(set(labels.tolist()), {0, 1})
        self.assertEqual(
            metadata["class_counts"],
            {"legitimate": 1, "phishing": 1},
        )
        self.assertEqual(metadata["columns_used"], ["URL", "label"])
        self.assertIn("Title", metadata["ignored_columns"])
        self.assertEqual(metadata["source_label_mapping"]["0"], "phishing")
        self.assertEqual(metadata["source_label_mapping"]["1"], "legitimate")
        self.assertEqual(metadata["exact_duplicate_urls_removed"], 1)

    def test_phiusiil_profile_rejects_non_phiusiil_schema(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dataset = Path(directory) / "wrong-schema.csv"
            with dataset.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=["url", "label"])
                writer.writeheader()
                writer.writerow({"url": "https://example.com", "label": "0"})

            with self.assertRaisesRegex(ValueError, "official CSV schema"):
                load_raw_url_dataset(dataset)

    def test_unknown_labels_fail_instead_of_being_silently_discarded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            dataset = Path(directory) / "unknown-label.csv"
            with dataset.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=["url", "label"])
                writer.writeheader()
                writer.writerow(
                    {"url": "https://example.com/", "label": "unverified"}
                )

            with self.assertRaisesRegex(ValueError, "Invalid label at CSV row 2"):
                load_raw_url_dataset(dataset, dataset_profile="generic")

    def test_registrable_domain_grouping_handles_multilevel_and_private_suffixes(self) -> None:
        self.assertEqual(
            _domain_group("https://login.example.co.uk/signin"),
            _domain_group("https://mail.example.co.uk/home"),
        )
        self.assertNotEqual(
            _domain_group("https://login.example.co.uk/signin"),
            _domain_group("https://other.co.uk/home"),
        )
        self.assertNotEqual(
            _domain_group("https://one.github.io/"),
            _domain_group("https://two.github.io/"),
        )

    def test_raw_url_pipeline_trains_from_strings(self) -> None:
        urls = [
            "https://safe-one.example/",
            "https://safe-two.example/",
            "https://login-one.evil/",
            "https://login-two.evil/",
        ]
        labels = [0, 0, 1, 1]
        pipeline = make_pipeline(LogisticRegression(max_iter=200))

        pipeline.fit(urls, labels)
        predictions = pipeline.predict(urls)

        self.assertEqual(predictions.tolist(), labels)

    def test_missing_dataset_fails_without_fabricated_training(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_raw_url_dataset(
                Path("ml/data/not-present.csv"),
                dataset_profile="generic",
            )


if __name__ == "__main__":
    unittest.main()
