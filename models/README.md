# `models/` — Module 4: Trained Model Artifacts

Binary model checkpoints (`.pkl`, `.joblib`, `.keras`, `.h5`) are excluded from Git tracking via `.gitignore`. Save your exported detectors here after training:

- `random_forest.joblib` — Tabular baseline classifier
- `xgboost.joblib` — Gradient-boosted tabular model
- `cnn_lstm.keras` — Time-windowed `1D CNN–LSTM` (`T = 10 × N`) model
- `scaler.joblib` — `StandardScaler` fit strictly on training sessions
- `ensemble_config.json` — Validation-tuned voting weights and decision thresholds
