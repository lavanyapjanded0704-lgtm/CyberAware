# CyberAware data and training directory

## Primary URL phishing dataset

The primary phishing URL dataset is the official [UCI PhiUSIIL Phishing URL
(Website) dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).
Its CSV contains 235,795 records and 56 columns, including the raw `URL` and
`label` columns. UCI documents `0` as phishing and `1` as legitimate. The
training loader maps these to CyberAware's internal labels (`1` phishing,
`0` legitimate).

The dataset is licensed CC BY 4.0. Cite: Prasad, A. & Chandra, S. (2024).
*PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository.
https://doi.org/10.1016/j.cose.2023.103545.

Training reads only `URL` and `label`. It ignores all other supplied columns,
including webpage/HTML-derived signals such as titles, page source structure,
forms, images, redirects, and resource counts. No page is opened or fetched.
The synthetic URL example is retained only at
`tests/fixtures/phishing_urls_synthetic.csv` for isolated tests. It is not
used for production training or prediction and must not be used for model
claims.

PhiUSIIL has no per-URL collection timestamps, so domain-separated test results
do not establish future-in-time performance. Model predictions can be wrong
and are not guarantees.

## Raw-URL phishing training

Download and extract the dataset locally. The CSV and candidate artifacts are
ignored by Git so the large dataset and model binaries are not accidentally
committed:

```powershell
$datasetDirectory = "ml\data\phiusiil"
New-Item -ItemType Directory -Force -Path $datasetDirectory | Out-Null
curl.exe --fail --location --silent --show-error `
  "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip" `
  --output "$datasetDirectory\phiusiil.zip"
if ($LASTEXITCODE -ne 0) { throw "UCI PhiUSIIL download failed." }
Expand-Archive `
  -Path "$datasetDirectory\phiusiil.zip" `
  -DestinationPath $datasetDirectory `
  -Force
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe ml\train_phishing_model.py `
  --dataset "$datasetDirectory\PhiUSIIL_Phishing_URL_Dataset.csv" `
  --dataset-profile phiusiil `
  --output ml\candidate_models\phiusiil `
  --reports ml\reports\candidates
```

The command saves a **candidate** model and report separately from the active
Flask model. Review the report's validation and independent-test metrics,
dataset checksum, label mapping, class counts, and split metadata before
activation. It compares Logistic Regression, Random Forest, and XGBoost;
validation F1 selects the model and independent-test results are reported for
each candidate. The split groups registrable domains using a bundled public
suffix list, and both classes must appear in every split.

Run the full tests before activation:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

After reviewing the report and tests, stop Flask, back up the active model, copy
`ml\candidate_models\phiusiil\phishing_url_model.joblib` to
`backend\models\phishing_url_model.joblib`, and restart Flask. The app caches
the loaded model for the process lifetime, so a restart is required. Keep the
dataset citation and license when sharing or redistributing it.

For another dataset, first verify its source, file structure, license, URL
column, and label convention. Use `--dataset-profile generic` only when numeric
labels follow CyberAware's convention (`0` legitimate, `1` phishing); otherwise
add and test an explicit dataset profile rather than guessing the mapping.

## QR image classifier

The QR URL detector must always decode the image and pass a decoded HTTP(S)
destination to the existing raw-URL phishing detector. The optional image
classifier is additional evidence; it does not replace URL analysis or open the
destination.

### Dataset source review

- **CIC-Trap4Phish 2025**: the [CIC-associated paper](https://arxiv.org/abs/2602.09015)
  describes an image task with 430,000 benign and 575,000 malicious QR images.
  It separately describes lexical analysis of decoded URL strings; those are
  not image samples or extracted image features. The authors describe CNN image
  classification and URL analysis as complementary approaches. Dataset-specific
  license terms and archive layout have not been verified from accessible files;
  inspect the official terms and actual archive before using it.
- **Mendeley Data, DOI 10.17632/cmhh7744sp.1**: the public record describes
  1,000 QR images (500 benign and 500 malicious) at 330x330 pixels and declares
  [CC BY 4.0](https://doi.org/10.17632/cmhh7744sp.1). It is an
  image-classification candidate. The dataset description is not proof of
  individual image labels or QR decodability; the actual files and
  decoded-image correspondence still need local verification.
- **Sadiq et al. QR dataset and Trad et al. quishing data**: the
  [CIC-Trap4Phish paper](https://arxiv.org/abs/2602.09015) describes other
  image datasets (including a 200,000-image Sadiq set) and QR images generated
  from phishing URLs (Trad et al.). These are useful leads, not verified
  training inputs: independently check the primary sources, file availability,
  license, labels and URL/image mapping before use.

### Audit and training

After obtaining an archive through its official source and confirming the data
terms, extract it locally and create `manifest.csv` with columns:
`path,label,decoded_url`. Labels are `benign`/`phishing` (or `0`/`1`). Paths
must remain inside the dataset directory. Every image must be readable, contain
a QR code, decode to the same normalized URL recorded in the manifest, and
have a class label.

Audit without training:

```powershell
.\.venv\Scripts\python.exe ml\train_qr_image_model.py `
  --manifest C:\path\to\qr-dataset\manifest.csv --audit-only
```

Train only after the archive and terms are reviewed. Supply the actual source
and verified license text so the saved artifact does not falsely assume a
particular dataset or license:

```powershell
.\.venv\Scripts\python.exe ml\train_qr_image_model.py `
  --manifest C:\path\to\qr-dataset\manifest.csv `
  --dataset-citation "Dataset citation or DOI" `
  --dataset-license "Verified license identifier and terms"
```

The pipeline removes duplicate image bytes and decoded URLs, fails on label
conflicts, verifies that each decoded image agrees with the manifest, extracts
the same HOG feature vector at training and inference, and uses domain-grouped
train/validation/test splits. It compares class-balanced Logistic Regression
and Random Forest, selects by validation F1, then reports independent-test
accuracy, precision, recall, F1 and confusion matrix. The optional image
artifact is saved separately at `backend/models/qr_code_image_model.joblib`.
Uncalibrated confidence values are not exposed.

The dataset summary and source claims do not replace inspection of the actual
files. No QR image model has been trained or evaluation scores claimed for this
project. Image datasets generated from URLs can leak source/renderer artifacts;
domain grouping helps but does not substitute for time- and campaign-separated
evaluation. The existing decoded-URL pipeline remains the primary protection
for newly generated QR images and previously unseen URLs.
