from __future__ import annotations

import csv
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import numpy as np
import zxingcpp
from PIL import Image

from backend.services.qr_image_model import IMAGE_SIZE, extract_qr_image_features
from ml.train_qr_image_model import _grouped_split, audit_dataset, main


class QrImageTrainingTests(unittest.TestCase):
    def test_feature_transform_is_fixed_length_and_finite(self) -> None:
        image = Image.new("RGB", (330, 330), "white")
        features = extract_qr_image_features(image)

        self.assertEqual(features.shape, ((IMAGE_SIZE // 8) ** 2 * 9,))
        self.assertTrue(np.isfinite(features).all())

    def test_domain_split_keeps_hosts_out_of_all_other_splits(self) -> None:
        urls = [
            f"https://brand{index}.com/login/{index}"
            for index in range(60)
        ]
        labels = np.asarray([index % 2 for index in range(60)])
        groups = np.asarray([f"brand{index}.com" for index in range(60)])
        train, validation, test = _grouped_split(labels, groups)

        train_groups = set(groups[train])
        validation_groups = set(groups[validation])
        test_groups = set(groups[test])
        self.assertTrue(train_groups.isdisjoint(validation_groups))
        self.assertTrue(train_groups.isdisjoint(test_groups))
        self.assertTrue(validation_groups.isdisjoint(test_groups))

    def test_audit_checks_qr_image_decoded_url_and_label_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = []
            for index in range(8):
                url = f"https://brand{index}.com/account/{index}"
                barcode = zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, url)
                path = root / f"code-{index}.png"
                Image.fromarray(np.asarray(barcode)).save(path)
                rows.append(
                    {
                        "path": path.name,
                        "label": "phishing" if index % 2 else "benign",
                        "decoded_url": url,
                    }
                )
            manifest = root / "manifest.csv"
            with manifest.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=["path", "label", "decoded_url"],
                )
                writer.writeheader()
                writer.writerows(rows)

            result = audit_dataset(manifest)

        self.assertFalse(result["training_performed"])
        self.assertEqual(result["data"]["samples"], 8)
        self.assertEqual(result["data"]["class_counts"]["phishing"], 4)
        self.assertIn("Not provided", result["dataset_license"])

    def test_main_audit_only_completes_without_training_or_model_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = []
            for index in range(8):
                url = f"https://brand{index}.com/account/{index}"
                barcode = zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, url)
                path = root / f"code-{index}.png"
                Image.fromarray(np.asarray(barcode)).save(path)
                rows.append(
                    {
                        "path": path.name,
                        "label": "phishing" if index % 2 else "benign",
                        "decoded_url": url,
                    }
                )
            manifest = root / "manifest.csv"
            with manifest.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=["path", "label", "decoded_url"],
                )
                writer.writeheader()
                writer.writerows(rows)

            model_dir = root / "models"
            reports_dir = root / "reports"
            stdout = StringIO()
            with (
                patch(
                    "sys.argv",
                    [
                        "train_qr_image_model.py",
                        "--manifest",
                        str(manifest),
                        "--output",
                        str(model_dir),
                        "--reports",
                        str(reports_dir),
                        "--audit-only",
                    ],
                ),
                patch("ml.train_qr_image_model.train") as train_mock,
                redirect_stdout(stdout),
            ):
                main()

            result = json.loads(stdout.getvalue())
            self.assertTrue(result["audit_only"])
            self.assertFalse(result["training_performed"])
            train_mock.assert_not_called()
            self.assertFalse(model_dir.exists())

    def test_audit_rejects_manifest_paths_outside_dataset_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.csv"
            with manifest.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=["path", "label", "decoded_url"],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "path": "..\\outside.png",
                        "label": "benign",
                        "decoded_url": "https://example.com/",
                    }
                )

            with self.assertRaisesRegex(ValueError, "escapes"):
                audit_dataset(manifest)


if __name__ == "__main__":
    unittest.main()
