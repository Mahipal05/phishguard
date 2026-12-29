# Model Card - PhishGuard URL Classifier
- **Model:** scikit-learn HistGradientBoostingClassifier
- **Features:** 16 URL-only features (length, entropy, suspicious tokens, brand lookalike edit distance, TLD, IP host, punycode, subdomains, HTTPS).
- **Metrics:** Evaluated on a 25% stratified held-out split; target F1 >= 0.92. Exact F1, precision, recall, and confusion matrix are saved to `models/metrics.json` and shown in the Admin Console.
- **Limitations:** URL-only scoring does not inspect HTML/JS content. Newly registered benign domains with long random paths may require allowlisting.
