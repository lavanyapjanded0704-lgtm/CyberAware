# Digital-arrest text dataset

`digital_arrest_messages.csv` contains 82 short, **synthetic and fictional** English-language examples (40 scam-pattern and 42 ordinary/educational). `label=1` means a message contains patterns written to resemble a digital-arrest scam; `label=0` means an ordinary/educational message. Examples were authored for this project and are not real messages, verified incidents, or representative prevalence data.

The dataset is for demonstrating text preprocessing, TF-IDF, model training, and route integration only. Random row-split metrics are not a measure of real-world performance. Before deployment, replace or augment it with a much larger, consented and appropriately de-identified dataset, reviewed labels, language coverage appropriate to users, and evaluations separated by conversation/source and time. Text may include benign discussion of police, courts, or payments, so keywords alone must never be treated as evidence of a crime.
